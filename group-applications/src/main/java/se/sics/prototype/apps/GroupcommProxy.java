/*******************************************************************************
 * Copyright (c) 2026, RISE AB
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without 
 * modification, are permitted provided that the following conditions 
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, 
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, 
 *    this list of conditions and the following disclaimer in the documentation 
 *    and/or other materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS 
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT 
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR 
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT 
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, 
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY 
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT 
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE 
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *******************************************************************************/
package se.sics.prototype.apps;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;

import org.eclipse.californium.core.CoapServer;
import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.coap.Response;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.core.network.Exchange;
import org.eclipse.californium.core.server.MessageDeliverer;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.proxy2.Coap2CoapTranslator;
import org.eclipse.californium.proxy2.TranslationException;
import org.eclipse.californium.proxy2.resources.ProxyCoapClientResource;
import org.eclipse.californium.scandium.DTLSConnector;
import org.eclipse.californium.scandium.config.DtlsConfig;
import org.eclipse.californium.scandium.config.DtlsConfig.DtlsRole;
import org.eclipse.californium.scandium.config.DtlsConnectorConfig;
import org.eclipse.californium.scandium.dtls.pskstore.SinglePskStore;

import se.sics.prototype.support.Tools;

/**
 * A proxy for group communication, based on
 * draft-ietf-core-groupcomm-proxy-07.
 * 
 * Client2 connects to the proxy using DTLS with a pre-shared key. The proxy
 * forwards its requests to Group B using multicast, and returns the response of
 * each server. All other requests are rejected.
 * 
 * Group OSCORE is still used end-to-end between Client2 and the servers, so the
 * proxy cannot read the requests and responses.
 * 
 * @author Rikard Höglund
 *
 */
public class GroupcommProxy {

	// Sets the default port to use
	private static final int DEFAULT_PORT = CoAP.DEFAULT_COAP_SECURE_PORT;

	// PSK identity of the only client that can use the proxy
	private static final String CLIENT_NAME = "Client2";

	// File with the PSK of the client
	private static final String PSK_FILE = "proxypsk.txt";
	private static final int PSK_MIN_LENGTH = 16;

	// Multicast IP and port of the only group that requests are forwarded to
	private static final String GROUP_IP = OscoreAsRsClient.groupB_multicastIP.getHostAddress();
	private static final int GROUP_PORT = CoAP.DEFAULT_COAP_PORT - 1000;

	static {
		CoapConfig.register();
		DtlsConfig.register();
	}

	/**
	 * Main method for the proxy
	 * 
	 * @param args input command line arguments
	 * 
	 * @throws Exception on failure to start the proxy
	 */
	public static void main(String[] args) throws Exception {

		Tools.printVersion();

		System.out.println("Starting Group Communication Proxy: GroupcommProxy...");

		// Parse command line arguments
		int port = DEFAULT_PORT;
		for (int i = 0; i < args.length; i++) {
			if (args[i].toLowerCase().endsWith("-port")) {
				port = Integer.parseInt(args[i + 1]);
				i++;
			} else if (args[i].toLowerCase().endsWith("-help")) {
				printHelp();
				System.exit(0);
			}
		}

		String psk = Tools.readPassword(PSK_FILE);
		if (psk.length() < PSK_MIN_LENGTH) {
			System.err.println("Error: The key in " + PSK_FILE + " must have at least " + PSK_MIN_LENGTH + " characters!");
			System.exit(1);
		}

		// The proxy can only be reached using DTLS. Clients without the PSK
		// fail in the handshake.
		Configuration config = Configuration.getStandard();
		DtlsConnectorConfig dtlsConfig = DtlsConnectorConfig.builder(config)
				.set(DtlsConfig.DTLS_ROLE, DtlsRole.SERVER_ONLY)
				.setAddress(new InetSocketAddress(port))
				.setPskStore(new SinglePskStore(CLIENT_NAME, psk.getBytes(StandardCharsets.UTF_8))).build();

		CoapServer proxy = new CoapServer(config);
		proxy.addEndpoint(new CoapEndpoint.Builder().setConfiguration(config)
				.setConnector(new DTLSConnector(dtlsConfig)).build());
		proxy.setMessageDeliverer(new GroupRequestDeliverer());
		proxy.start();

		System.out.println("Proxy listening on port " + port + " (DTLS)");
		System.out.println("Forwarding requests from " + CLIENT_NAME + " to " + GROUP_IP + ":" + GROUP_PORT);
	}

	/**
	 * Forwards requests to the group, and rejects all others.
	 */
	private static class GroupRequestDeliverer implements MessageDeliverer {

		private final Coap2CoapTranslator translator = new Coap2CoapTranslator();
		private final ProxyCoapClientResource forwarder = new ProxyCoapClientResource("coap2coap", false, false,
				translator);

		@Override
		public void deliverRequest(Exchange exchange) {
			Request request = exchange.getRequest();
			if (isForGroup(request)) {
				System.out.println("Forwarding request from " + request.getSourceContext().getPeerAddress());
				forwarder.handleRequest(exchange);
			} else {
				System.out.println("Rejecting request from " + request.getSourceContext().getPeerAddress());
				exchange.sendResponse(new Response(ResponseCode.UNAUTHORIZED));
			}
		}

		@Override
		public void deliverResponse(Exchange exchange, Response response) {
			// The proxy sends its requests from another endpoint
		}

		/**
		 * Check that a request is to be forwarded to the group
		 * 
		 * @param request the request from the client
		 * @return true if the destination is the group
		 */
		private boolean isForGroup(Request request) {
			if (!request.getOptions().hasProxyUri() && !request.getOptions().hasProxyScheme()) {
				return false;
			}
			try {
				URI destination = translator.getDestinationURI(request, translator.getExposedInterface(request));
				return CoAP.COAP_URI_SCHEME.equals(destination.getScheme()) && GROUP_IP.equals(destination.getHost())
						&& destination.getPort() == GROUP_PORT;
			} catch (TranslationException e) {
				return false;
			}
		}
	}

	/**
	 * Print help message with valid command line arguments
	 */
	private static void printHelp() {
		System.out.println("Usage: [ -port Port ] [ -help ]");

		System.out.println("Options:");

		System.out.print("-port");
		System.out.println("\t Port to listen on, using DTLS (default: " + DEFAULT_PORT + ")");

		System.out.print("-help");
		System.out.println("\t Print help");

		System.out.println("The key of " + CLIENT_NAME + " is read from the file " + PSK_FILE
				+ ", in the folder the proxy is started from.");
	}
}
