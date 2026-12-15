/*******************************************************************************
 * Copyright (c) 2026 RISE SICS and others.
 * 
 * All rights reserved. This program and the accompanying materials
 * are made available under the terms of the Eclipse Public License v2.0
 * and Eclipse Distribution License v1.0 which accompany this distribution.
 * 
 * The Eclipse Public License is available at
 *    http://www.eclipse.org/legal/epl-v20.html
 * and the Eclipse Distribution License is available at
 *    http://www.eclipse.org/org/documents/edl-v10.html.
 * 
 * Contributors:
 *    Rikard Höglund (RISE SICS)
 *    
 ******************************************************************************/
package org.eclipse.californium.proxy2.resources;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import org.eclipse.californium.core.CoapClient;
import org.eclipse.californium.core.CoapResource;
import org.eclipse.californium.core.CoapResponse;
import org.eclipse.californium.core.CoapServer;
import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.coap.option.IntegerOption;
import org.eclipse.californium.core.coap.option.StandardOptionRegistry;
import org.eclipse.californium.core.config.CoapConfig;
import org.eclipse.californium.core.network.CoapEndpoint;
import org.eclipse.californium.core.server.resources.CoapExchange;
import org.eclipse.californium.core.test.CountingCoapHandler;
import org.eclipse.californium.elements.AddressEndpointContext;
import org.eclipse.californium.elements.UDPConnector;
import org.eclipse.californium.elements.UdpMulticastConnector;
import org.eclipse.californium.elements.category.Medium;
import org.eclipse.californium.elements.config.Configuration;
import org.eclipse.californium.elements.util.NetworkInterfacesUtil;
import org.eclipse.californium.proxy2.ClientSingleEndpoint;
import org.eclipse.californium.proxy2.Coap2CoapTranslator;
import org.eclipse.californium.rule.CoapNetworkRule;
import org.eclipse.californium.rule.CoapThreadsRule;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.experimental.categories.Category;

/**
 * Tests a proxy that forwards a request to a group of two servers. The second
 * server delays its response.
 */
@Category(Medium.class)
public class GroupcommProxyTest {

	@ClassRule
	public static CoapNetworkRule network = new CoapNetworkRule(CoapNetworkRule.Mode.NATIVE,
			CoapNetworkRule.Mode.DIRECT);

	@ClassRule
	public static CoapThreadsRule cleanup = new CoapThreadsRule();

	private static final int GROUP_PORT = CoAP.DEFAULT_COAP_PORT + 3000;
	private static final int SERVER_DELAY_MILLIS = 1500;
	private static final int TIMEOUT_MILLIS = 3000;

	private static Configuration config;
	private static InetSocketAddress proxyAddress;
	private static Map<String, InetSocketAddress> servers = new HashMap<>();

	@BeforeClass
	public static void setup() throws Exception {
		config = network.getStandardTestConfig();
		config.set(CoapConfig.LEISURE, 100, TimeUnit.MILLISECONDS);
		startServer("server 1", 0);
		startServer("server 2", SERVER_DELAY_MILLIS);
		startProxy();
	}

	@Test
	public void testMulticastTimeoutMissing() throws Exception {
		CountingCoapHandler handler = sendGroupRequest(null);

		CoapResponse response = handler.waitOnLoad(TIMEOUT_MILLIS);
		assertNotNull("missing response", response);
		assertEquals(ResponseCode.BAD_REQUEST, response.getCode());
		IntegerOption multicastTimeout = response.getOptions()
				.getOtherOption(StandardOptionRegistry.MULTICAST_TIMEOUT);
		assertNotNull("missing Multicast-Timeout", multicastTimeout);
		assertEquals(0, multicastTimeout.getIntegerValue());
		assertFalse("missing diagnostic payload", response.getResponseText().isEmpty());
		assertNull("request was forwarded", handler.waitOnLoad(TIMEOUT_MILLIS));
	}

	@Test
	public void testResponsesOfAllServers() throws Exception {
		CountingCoapHandler handler = sendGroupRequest(3);

		assertResponse("server 1", handler.waitOnLoad(TIMEOUT_MILLIS));
		assertResponse("server 2", handler.waitOnLoad(TIMEOUT_MILLIS));
	}

	@Test
	public void testLateResponseIsIgnored() throws Exception {
		CountingCoapHandler handler = sendGroupRequest(1);

		assertResponse("server 1", handler.waitOnLoad(TIMEOUT_MILLIS));
		assertNull("late response was forwarded", handler.waitOnLoad(TIMEOUT_MILLIS));
	}

	@Test
	public void testMulticastTimeoutZero() throws Exception {
		CountingCoapHandler handler = sendGroupRequest(0);

		assertNull("response was forwarded", handler.waitOnLoad(TIMEOUT_MILLIS));
	}

	private static void assertResponse(String server, CoapResponse response) {
		assertNotNull("missing response of " + server, response);
		assertEquals(ResponseCode.CONTENT, response.getCode());
		assertEquals(server, response.getResponseText());
		assertEquals(servers.get(server), ReplyFromOption.getServer(response.getOptions()));
	}

	private static CountingCoapHandler sendGroupRequest(Integer multicastTimeout) throws Exception {
		Request request = Request.newGet();
		request.setDestinationContext(new AddressEndpointContext(proxyAddress));
		request.setProxyUri("coap://" + CoAP.MULTICAST_IPV4.getHostAddress() + ":" + GROUP_PORT + "/hello");
		if (multicastTimeout != null) {
			request.getOptions().addOption(StandardOptionRegistry.MULTICAST_TIMEOUT.create(multicastTimeout));
		}
		request.setMultiResponse(true);

		CoapEndpoint endpoint = new CoapEndpoint.Builder().setConfiguration(config).build();
		cleanup.add(endpoint);
		CoapClient client = new CoapClient();
		cleanup.add(client);
		client.setEndpoint(endpoint);
		CountingCoapHandler handler = new CountingCoapHandler();
		client.advanced(handler, request);
		return handler;
	}

	private static void startServer(final String name, final int delayMillis) throws Exception {
		InetAddress host = NetworkInterfacesUtil.getMulticastInterfaceIpv4();
		if (host == null) {
			host = InetAddress.getLoopbackAddress();
		}
		UDPConnector connector = new UDPConnector(new InetSocketAddress(host, 0), config);
		connector.addMulticastReceiver(new UdpMulticastConnector.Builder().setLocalPort(GROUP_PORT)
				.addMulticastGroup(CoAP.MULTICAST_IPV4).setMulticastReceiver(true).setConfiguration(config).build());
		CoapEndpoint endpoint = new CoapEndpoint.Builder().setConfiguration(config).setConnector(connector).build();

		CoapServer server = new CoapServer(config);
		server.addEndpoint(endpoint);
		server.add(new CoapResource("hello") {

			@Override
			public void handleGET(CoapExchange exchange) {
				assertTrue(exchange.isMulticastRequest());
				if (exchange.getRequestOptions().hasOption(StandardOptionRegistry.MULTICAST_TIMEOUT)) {
					// The option is only for the proxy
					exchange.respond(ResponseCode.BAD_OPTION);
					return;
				}
				try {
					Thread.sleep(delayMillis);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				exchange.respond(ResponseCode.CONTENT, name);
			}
		});
		server.start();
		cleanup.add(server);
		servers.put(name, endpoint.getAddress());
	}

	private static void startProxy() throws Exception {
		CoapEndpoint outgoing = new CoapEndpoint.Builder().setConfiguration(config).build();
		CoapEndpoint incoming = new CoapEndpoint.Builder().setConfiguration(config)
				.setInetSocketAddress(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0)).build();
		Coap2CoapTranslator translator = new Coap2CoapTranslator();
		final ProxyCoapClientResource resource = new ProxyCoapClientResource("coap2coap", false, false, translator,
				new ClientSingleEndpoint(outgoing));

		CoapServer proxy = new CoapServer(config);
		proxy.addEndpoint(incoming);
		ForwardProxyMessageDeliverer deliverer = new ForwardProxyMessageDeliverer(proxy.getRoot(), translator, config);
		deliverer.addProxyCoapResources(resource);
		proxy.setMessageDeliverer(deliverer);
		proxy.start();
		cleanup.add(outgoing);
		cleanup.add(proxy);
		proxyAddress = incoming.getAddress();
	}
}
