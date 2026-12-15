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
package se.sics.prototype.support;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import org.eclipse.californium.core.CoapClient;
import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.CoAP.Type;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.coap.option.StandardOptionRegistry;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.elements.AddressEndpointContext;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.scandium.DTLSConnector;
import org.eclipse.californium.scandium.config.DtlsConfig;
import org.eclipse.californium.scandium.config.DtlsConfig.DtlsRole;
import org.eclipse.californium.scandium.config.DtlsConnectorConfig;
import org.eclipse.californium.scandium.dtls.pskstore.SinglePskStore;

/**
 * Connection from a client to the GroupcommProxy, using DTLS with a pre-shared
 * key. The proxy forwards the requests of the client to its group.
 */
public class ProxyConnection {

	// File with the PSK of the client
	private static final String PSK_FILE = "proxypsk.txt";

	// Time in seconds without messages, after which the next request starts a
	// new DTLS handshake. Needed to reach a proxy that was restarted.
	private static final int HANDSHAKE_TIMEOUT = 30;

	private final String proxyHost;
	private final int proxyPort;
	private final DTLSConnector connector;
	private final CoapClient client;

	/**
	 * Prepare the connection. The DTLS handshake is done when the first request
	 * is sent.
	 * 
	 * @param proxyURI the URI of the proxy
	 * @param clientName the name of the client, used as PSK identity
	 * @param config the configuration to use
	 * @throws IOException on failure to read the PSK
	 */
	public ProxyConnection(String proxyURI, String clientName, Configuration config) throws IOException {
		URI uri = URI.create(proxyURI);
		proxyHost = uri.getHost();
		proxyPort = uri.getPort() == -1 ? CoAP.DEFAULT_COAP_SECURE_PORT : uri.getPort();

		byte[] psk = Tools.readPassword(PSK_FILE).getBytes(StandardCharsets.UTF_8);

		connector = new DTLSConnector(DtlsConnectorConfig.builder(config)
				.set(DtlsConfig.DTLS_ROLE, DtlsRole.CLIENT_ONLY)
				.set(DtlsConfig.DTLS_AUTO_HANDSHAKE_TIMEOUT, HANDSHAKE_TIMEOUT, TimeUnit.SECONDS)
				.setAddress(new InetSocketAddress(0)).setPskStore(new SinglePskStore(clientName, psk)).build());

		client = new CoapClient(proxyURI);
		client.setEndpoint(new CoapEndpoint.Builder().setConfiguration(config).setConnector(connector).build());
	}

	/**
	 * Get the client to send requests to the proxy with
	 * 
	 * @return the client
	 */
	public CoapClient getClient() {
		return client;
	}

	/**
	 * Prepare a request, so that the proxy forwards it to the group
	 * 
	 * @param request the request
	 * @param groupURI the URI of the resource at the group
	 * @param multicastTimeout time in seconds during which the proxy returns
	 *            responses
	 */
	public void prepareRequest(Request request, String groupURI, int multicastTimeout) {
		// Set the address for each request. Otherwise the client only sends
		// them in the DTLS session of the first response, which is lost when
		// the proxy restarts.
		request.setDestinationContext(new AddressEndpointContext(new InetSocketAddress(proxyHost, proxyPort)));
		// Unlike a multicast request, this one can be confirmed
		request.setType(Type.CON);
		request.setMultiResponse(true);
		request.getOptions().setProxyUri(groupURI);
		request.getOptions().addOption(StandardOptionRegistry.MULTICAST_TIMEOUT.create(multicastTimeout));
	}

	/**
	 * Stop waiting for responses to a request
	 * 
	 * @param request the request
	 * @param noResponses true if there was no response at all
	 */
	public void finishRequest(Request request, boolean noResponses) {
		// A request that allows multiple responses is otherwise never removed
		request.cancel();

		// The proxy may have been restarted, so start over with a new DTLS
		// handshake for the next request
		if (noResponses) {
			connector.clearConnectionState();
		}
	}
}
