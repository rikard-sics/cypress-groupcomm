/*******************************************************************************
 * Copyright (c) 2018 Bosch Software Innovations GmbH and others.
 * 
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v1.0
 * and Eclipse Distribution License v1.0 which accompany this distribution.
 * 
 * The Eclipse Public License is available at
 *    http://www.eclipse.org/legal/epl-v10.html
 * and the Eclipse Distribution License is available at
 *    http://www.eclipse.org/org/documents/edl-v10.html.
 * 
 * Contributors:
 *    Bosch Software Innovations - initial creation
 *    Rikard Höglund (RISE)
 ******************************************************************************/
package se.sics.prototype.groupapps;

import java.io.File;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import org.eclipse.californium.core.CoapClient;
import org.eclipse.californium.core.CoapHandler;
import org.eclipse.californium.core.CoapResponse;
import org.eclipse.californium.core.Utils;
import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.CoAP.Type;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.elements.config.Configuration.DefinitionsProvider;
import org.eclipse.californium.elements.util.Bytes;
import org.eclipse.californium.oscore.HashMapCtxDB;
import org.eclipse.californium.oscore.OSException;
import org.eclipse.californium.oscore.InstallCryptoProviders;
import org.eclipse.californium.oscore.OSCoreCoapStackFactory;
import org.eclipse.californium.oscore.Utility;
import org.eclipse.californium.oscore.group.GroupCtx;
import org.eclipse.californium.proxy2.resources.ReplyFromOption;
import org.eclipse.paho.mqttv5.client.MqttClient;
import org.eclipse.paho.mqttv5.client.MqttConnectionOptions;
import org.eclipse.paho.mqttv5.common.MqttException;
import org.eclipse.paho.mqttv5.common.MqttMessage;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import se.sics.prototype.support.ProxyConnection;
import se.sics.prototype.support.Tools;

/**
 * Group OSCORE client application. Publishes responses from the servers to
 * Yggio using MQTT.
 * 
 * Topics:
 * 
 * yggio/generic/v2/rise-dev-server1/unique/topic/100
 * yggio/generic/v2/rise-dev-server2/unique/topic/100
 * yggio/generic/v2/rise-dev-server3/unique/topic/100
 * yggio/generic/v2/rise-dev-server4/unique/topic/100
 * yggio/generic/v2/rise-dev-server5/unique/topic/100
 * yggio/generic/v2/rise-dev-server6/unique/topic/100
 * 
 */
public class YggioGroupOscoreClient {

	/**
	 * File name for network configuration.
	 */
	private static final File CONFIG_FILE = new File("CaliforniumMulticast.properties");
	/**
	 * Header for network configuration.
	 */
	private static final String CONFIG_HEADER = "Californium CoAP Properties file for Multicast Client";
	/**
	 * Special network configuration defaults handler.
	 */
	private static DefinitionsProvider DEFAULTS = new DefinitionsProvider() {

		@Override
		public void applyDefinitions(Configuration config) {
			config.set(CoapConfig.MULTICAST_BASE_MID, 65000);
		}

	};

	/**
	 * Time to wait for replies to the multicast request
	 */
	private static final int HANDLER_TIMEOUT = 8000;

	/**
	 * Time in seconds during which the proxy returns responses, if one is used.
	 * Must be shorter than the time to wait for replies.
	 */
	private static final int MULTICAST_TIMEOUT = 6;

	/**
	 * Whether to use OSCORE or not.
	 */
	static final boolean useOSCORE = true;
	//
	// /**
	// * Multicast address to send to (use the first line to set a custom one).
	// */
	// //static final InetAddress multicastIP = new
	// InetSocketAddress("FF01:0:0:0:0:0:0:FD", 0).getAddress();
	// static final InetAddress multicastIP = CoAP.MULTICAST_IPV4;

	/**
	 * Port to send to.
	 */
	private static final int destinationPort = CoAP.DEFAULT_COAP_PORT - 1000;

	/**
	 * Resource to perform request against.
	 */
	static final String requestResource = "/temp";

	/**
	 * Payload in request sent (POST)
	 */
	// static final String requestPayload = "on";

	/**
	 * Indicate if the basic UI for the client should be enabled
	 */
	// static final boolean ui = true;

	/**
	 * OSCORE Security Context database (sender)
	 */
	private final static HashMapCtxDB db = new HashMapCtxDB();

	/**
	 * URI to perform request against.
	 */
	static String requestURI;

	private static CoapClient client;

	/**
	 * Connection to the proxy that group requests are sent to. Is null if they
	 * are sent to the group directly.
	 */
	private static ProxyConnection proxy;

	/**
	 * Start using a new Group OSCORE context, after having joined the group
	 * again. The previous context and its keys are deleted.
	 * 
	 * @param newCtx the new Group OSCORE context
	 * @throws OSException on failure to add the context
	 */
	public static void updateContext(GroupCtx newCtx) throws OSException {
		db.purge();
		db.addContext(requestURI, newCtx);
	}

	/**
	 * Initialize and start Group OSCORE client.
	 * 
	 * @param derivedCtx the Group OSCORE context
	 * @param multicastIP multicast IP to send to
	 * @param setClientName name of this client (Client1 / Client2)
	 * @param ipAddress the IP to bind to when sending
	 * @param proxyURI URI of the proxy to use, or null to use none
	 * 
	 * @throws Exception on failure
	 */
	public static void start(GroupCtx derivedCtx, InetAddress multicastIP, String setClientName, String ipAddress,
			String proxyURI) throws Exception {

		// Create and connect MQTT client
		MqttClient mqttClient = createAndConnectClient(setClientName);

		/**
		 * URI to perform request against. Need to check for IPv6 to surround it
		 * with []
		 */
		if (multicastIP instanceof Inet6Address) {
			requestURI = "coap://" + "[" + multicastIP.getHostAddress() + "]" + ":" + destinationPort + requestResource;
		} else {
			requestURI = "coap://" + multicastIP.getHostAddress() + ":" + destinationPort + requestResource;
		}

		// Install cryptographic providers
		InstallCryptoProviders.installProvider();
		// InstallCryptoProviders.generateCounterSignKey(); //For generating
		// keys

		// If OSCORE is being used set the context information
		GroupCtx ctx = null;
		if (useOSCORE) {
			ctx = derivedCtx;
			// ctx.REPLAY_CHECK = true; //Enable replay checks
			db.addContext(requestURI, ctx);

			OSCoreCoapStackFactory.useAsDefault(db);
		}

		Configuration config = Configuration.createWithFile(CONFIG_FILE, CONFIG_HEADER, DEFAULTS);

		CoapEndpoint endpoint = null;
		if (ipAddress == null) {
			endpoint = new CoapEndpoint.Builder().setConfiguration(config).build();
		} else {
			InetAddress localAddress = InetAddress.getByName(ipAddress);
			endpoint = new CoapEndpoint.Builder().setInetSocketAddress(new InetSocketAddress(localAddress, 0))
					.setConfiguration(config).build();
		}

		client = new CoapClient();

		client.setEndpoint(endpoint);
		client.setURI(requestURI);

		if (proxyURI != null) {
			proxy = new ProxyConnection(proxyURI, setClientName, config);
		}

		// Information about the sender
		System.out.println("==================");
		System.out.println("*Yggio Multicast sender");
		System.out.println("Uses OSCORE: " + useOSCORE);
		System.out.println("Request destination: " + requestURI);
		System.out.println("Request destination port: " + destinationPort);
		System.out.println("Proxy: " + proxyURI);
		System.out.println("Outgoing IP: " + endpoint.getAddress().getHostString());
		System.out.println("Outgoing port: " + endpoint.getAddress().getPort());
		System.out.println("=");

		System.out.print("*");
		Utility.printContextInfo(ctx);
		System.out.println("==================");

		System.out.println("");
		System.out.println("Ready to send requests to the OSCORE group.");

		// Continously send requests every 2 minutes
		while (true) {

			ArrayList<CoapResponse> responses = sendRequest();
			// Handle responses (publish to Yggio using MQTT)
			for (int i = 0; i < responses.size(); i++) {

				CoapResponse theResponse = responses.get(i);
				if (theResponse == null) {
					continue;
				}
				String resPayload = theResponse.getResponseText();
				if (resPayload == null || resPayload.isEmpty()) {
					continue;
				}

				// Parse JSON and extract server name
				JsonObject json;
				try {
					json = JsonParser.parseString(resPayload).getAsJsonObject();
				} catch (Exception e) {
					System.out.println("Invalid JSON payload: " + resPayload);
					continue;
				}
				if (!json.has("serverName") || json.get("serverName").isJsonNull()) {
					System.out.println("Could not find serverName in payload: " + resPayload);
					continue;
				}
				String serverName;
				try {
					serverName = json.get("serverName").getAsString().toLowerCase(Locale.ROOT);
				} catch (Exception e) {
					System.out.println("Invalid serverName in payload: " + resPayload);
					continue;
				}

				// Add RTT to JSON
				Long rttNanos = theResponse.advanced().getApplicationRttNanos();

				if (rttNanos != null) {
					json.addProperty("responseRttMs", TimeUnit.NANOSECONDS.toMillis(rttNanos));
					json.addProperty("responseRttNanos", rttNanos);
				}

				// Add CoAP payload size (bytes) to JSON
				int payloadSizeBytes = resPayload.getBytes(StandardCharsets.UTF_8).length;
				json.addProperty("responsePayloadSize", payloadSizeBytes);

				// Use topic based on the server name
				String mqttTopic = "yggio/generic/v2/rise-dev-" + serverName + "/unique/topic/100";

				String mqttPayload = json.toString();

				// Actually publish it to Yggio staging
				Thread.sleep(200);
				System.out.println("Attempting to publish response info for: " + serverName);
				if (!mqttClient.isConnected()) {
					System.err.println(
							"[MQTT] Publish FAILED (not connected) -> server=" + serverName + " topic=" + mqttTopic);
				} else {
					try {
						MqttMessage msg = new MqttMessage(mqttPayload.getBytes(StandardCharsets.UTF_8));
						msg.setQos(0);
						mqttClient.publish(mqttTopic, msg);

						System.out.println("[MQTT] Published for -> server=" + serverName + " topic=" + mqttTopic
								+ " payload=" + mqttPayload);
					} catch (MqttException e) {
						System.err.println("[MQTT] Publish FAILED for -> server=" + serverName + " topic=" + mqttTopic);
						e.printStackTrace();
					}
				}
			}

			// Sleep 2 minutes before sending next request
			Thread.sleep(2 * 60 * 1000);
		}

	}

	/**
	 * 
	 * /** Method for building and sending Group OSCORE requests.
	 * 
	 * @param client to use for sending
	 * @return list with responses from servers
	 */
	private static ArrayList<CoapResponse> sendRequest() {

		System.out.println("In sendRequest()");

		Request multicastRequest = Request.newGet();
		multicastRequest.setType(Type.NON);
		if (useOSCORE) {
			multicastRequest.getOptions().setOscore(Bytes.EMPTY);
			client.setURI(requestURI);
		}

		// Send the request to the proxy, if one is used
		CoapClient sender = client;
		if (proxy != null) {
			proxy.prepareRequest(multicastRequest, requestURI, MULTICAST_TIMEOUT);
			sender = proxy.getClient();
		}

		handler.clearResponses();
		try {
			String host = new URI(sender.getURI()).getHost();
			int port = new URI(sender.getURI()).getPort();
			System.out.println("Sending to: " + host + ":" + port);
		} catch (URISyntaxException e) {
			System.err.println("Failed to parse destination URI");
			e.printStackTrace();
		}
		System.out.println("Sending from: " + sender.getEndpoint().getAddress());
		System.out.println(Utils.prettyPrint(multicastRequest));

		// sends a multicast request
		sender.advanced(handler, multicastRequest);
		while (handler.waitOn(HANDLER_TIMEOUT)) {
			// Wait for responses
		}

		if (sender != client) {
			proxy.finishRequest(multicastRequest, handler.getResponses().isEmpty());
		}

		return handler.getResponses();

	}

	private static final MultiCoapHandler handler = new MultiCoapHandler();

	private static class MultiCoapHandler implements CoapHandler {

		private boolean on;
		private ArrayList<CoapResponse> responseMessages = new ArrayList<CoapResponse>();

		public synchronized boolean waitOn(long timeout) {
			on = false;
			try {
				wait(timeout);
			} catch (InterruptedException e) {
				//
			}
			return on;
		}

		private synchronized void on() {
			on = true;
			notifyAll();
		}

		private synchronized ArrayList<CoapResponse> getResponses() {
			return responseMessages;
		}

		private synchronized void clearResponses() {
			responseMessages.clear();
		}

		/**
		 * Handle and parse incoming responses.
		 */
		@Override
		public void onLoad(CoapResponse response) {
			on();

			// System.out.println("Receiving to: ");
			System.out.println("Receiving from: " + response.advanced().getSourceContext().getPeerAddress());

			// Added by the proxy, when one is used
			InetSocketAddress server = ReplyFromOption.getServer(response.getOptions());
			if (server != null) {
				System.out.println("Reply-From: " + server);
			}

			System.out.println(Utils.prettyPrint(response));

			responseMessages.add(response);
		}

		@Override
		public void onError() {
			System.err.println("error");
		}
	}

	/**
	 * Create MQTT client and connect to Yggio staging
	 * 
	 * @param clientName the name of the client
	 * @return a connected MQTT client
	 * @throws MqttException on failure
	 */
	private static MqttClient createAndConnectClient(String clientName) throws MqttException, IOException {
		String broker = "tcp://mqtt.staging.yggio.net:1883";
		String clientId = "coap-bridge-" + clientName.toLowerCase();

		MqttClient client = new MqttClient(broker, clientId);

		MqttConnectionOptions options = new MqttConnectionOptions();
		options.setUserName("cypress-rise-basic");
		String password = Tools.readPassword("mqttpw.txt");
		options.setPassword(password.getBytes(StandardCharsets.UTF_8));

		options.setAutomaticReconnect(true); // auto reconnect
		options.setCleanStart(true);

		client.connect(options);

		// Wait until actually connected (usually immediate, but safe)
		int retries = 0;
		while (!client.isConnected()) {
			try {
				Thread.sleep(100);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new MqttException(e);
			}

			retries++;
			if (retries > 100) { // 10 seconds
				throw new MqttException(new Throwable("MQTT connection timeout"));
			}
		}

		System.out.println("MQTT connected with clientId: " + clientId);

		return client;
	}

}
