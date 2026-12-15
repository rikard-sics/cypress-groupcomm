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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.net.InetSocketAddress;

import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.coap.CoAP.Type;
import org.eclipse.californium.core.coap.Message;
import org.eclipse.californium.core.coap.OptionSet;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.coap.Response;
import org.eclipse.californium.core.coap.Token;
import org.eclipse.californium.core.coap.option.IntegerOption;
import org.eclipse.californium.core.coap.option.StandardOptionRegistry;
import org.eclipse.californium.core.network.serialization.UdpDataParser;
import org.eclipse.californium.core.network.serialization.UdpDataSerializer;
import org.eclipse.californium.elements.category.Small;
import org.eclipse.californium.elements.util.StringUtil;
import org.junit.Test;
import org.junit.experimental.categories.Category;

/**
 * Tests the options of draft-ietf-core-groupcomm-proxy-07: their encoding, and
 * that they are still there after a message was sent and received.
 */
@Category(Small.class)
public class GroupcommProxyOptionsTest {

	@Test
	public void testReplyFromWithPort() {
		// [-1, [h'C0A8002C', 4683]]
		assertReplyFrom(new InetSocketAddress("192.168.0.44", 4683), "82208244C0A8002C19124B");
	}

	@Test
	public void testReplyFromWithDefaultPort() {
		// [-1, [h'C0A8002C']]
		assertReplyFrom(new InetSocketAddress("192.168.0.44", 5683), "82208144C0A8002C");
	}

	@Test
	public void testReplyFromWithIpv6() {
		// [-1, [h'20010DB8000000000000000000000001', 61616]]
		assertReplyFrom(new InetSocketAddress("2001:db8::1", 61616),
				"8220825020010DB800000000000000000000000119F0B0");
	}

	@Test
	public void testReplyFromMissing() {
		assertNull(ReplyFromOption.getServer(new OptionSet()));
	}

	@Test
	public void testReplyFromNotReadable() {
		// no CBOR array
		assertNotReadable("0000000000");
		// [-2, [h'C0A8002C']], scheme coaps
		assertNotReadable("82218144C0A8002C");
		// [-1, ["example", "com"]], a host name
		assertNotReadable("822082676578616D706C6563636F6D");
		// [-1, [h'C0A8002C', 65536]], port too large
		assertNotReadable("82208244C0A8002C1A00010000");
		// [-1, [h'C0A800']], not an IP address
		assertNotReadable("82208143C0A800");
	}

	@Test
	public void testMulticastTimeout() {
		assertMulticastTimeout(0, "");
		assertMulticastTimeout(5, "05");
		assertMulticastTimeout(300, "012C");
	}

	private static void assertReplyFrom(InetSocketAddress server, String hex) {
		Response response = new Response(ResponseCode.CONTENT);
		response.setType(Type.NON);
		response.getOptions().addOption(ReplyFromOption.create(server));
		assertArrayEquals(StringUtil.hex2ByteArray(hex), ReplyFromOption.create(server).getValue());
		assertEquals(server, ReplyFromOption.getServer(sendAndReceive(response).getOptions()));
	}

	private static void assertNotReadable(String hex) {
		OptionSet options = new OptionSet();
		options.addOption(StandardOptionRegistry.REPLY_FROM.create(StringUtil.hex2ByteArray(hex)));
		assertNull(hex, ReplyFromOption.getServer(options));
	}

	private static void assertMulticastTimeout(int seconds, String hex) {
		IntegerOption option = StandardOptionRegistry.MULTICAST_TIMEOUT.create(seconds);
		assertArrayEquals(StringUtil.hex2ByteArray(hex), option.encode());

		Request request = Request.newGet();
		request.setType(Type.NON);
		request.getOptions().addOption(option);
		IntegerOption received = sendAndReceive(request).getOptions()
				.getOtherOption(StandardOptionRegistry.MULTICAST_TIMEOUT);
		assertEquals(seconds, received.getIntegerValue());
	}

	private static Message sendAndReceive(Message message) {
		message.setMID(1);
		message.setToken(Token.EMPTY);
		byte[] bytes = message instanceof Request ? new UdpDataSerializer().getByteArray((Request) message)
				: new UdpDataSerializer().getByteArray((Response) message);
		return new UdpDataParser().parseMessage(bytes);
	}
}
