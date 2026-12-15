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

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;

import org.eclipse.californium.core.coap.CoAP;
import org.eclipse.californium.core.coap.OptionSet;
import org.eclipse.californium.core.coap.option.OpaqueOption;
import org.eclipse.californium.core.coap.option.StandardOptionRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.upokecenter.cbor.CBORObject;

/**
 * Creates and reads the Reply-From option, which a proxy adds to the responses
 * to a group request to tell the client which server each response comes from.
 * <p>
 * The value is a CRI with scheme and authority. Only what a forward proxy for
 * CoAP over UDP needs is supported: the scheme "coap" and an IP address. The
 * port is left out, if it is the default port 5683.
 * <p>
 * Example: {@code coap://192.168.0.44:4683} is encoded as the CBOR array
 * {@code [-1, [h'C0A8002C', 4683]]}.
 * 
 * @see <a href=
 *      "https://datatracker.ietf.org/doc/html/draft-ietf-core-groupcomm-proxy-07#section-3"
 *      target= "_blank">The Reply-From Option</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-core-href-30"
 *      target= "_blank">Constrained Resource Identifiers (CRI)</a>
 */
public final class ReplyFromOption {

	private static final Logger LOGGER = LoggerFactory.getLogger(ReplyFromOption.class);

	/**
	 * CRI scheme-id of the scheme "coap".
	 */
	private static final int SCHEME_ID_COAP = -1;

	private ReplyFromOption() {
	}

	/**
	 * Create the option.
	 * 
	 * @param server address of the server the response comes from
	 * @return the Reply-From option
	 */
	public static OpaqueOption create(InetSocketAddress server) {
		CBORObject authority = CBORObject.NewArray();
		authority.Add(server.getAddress().getAddress());
		if (server.getPort() != CoAP.DEFAULT_COAP_PORT) {
			authority.Add(server.getPort());
		}
		CBORObject cri = CBORObject.NewArray();
		cri.Add(SCHEME_ID_COAP);
		cri.Add(authority);

		return StandardOptionRegistry.REPLY_FROM.create(cri.EncodeToBytes());
	}

	/**
	 * Get the address of the server a response comes from.
	 * 
	 * @param options the options of the response
	 * @return the address of the server, or {@code null}, if the option is
	 *         missing or cannot be read
	 */
	public static InetSocketAddress getServer(OptionSet options) {
		OpaqueOption option = options.getOtherOption(StandardOptionRegistry.REPLY_FROM);
		if (option == null) {
			return null;
		}
		try {
			CBORObject cri = CBORObject.DecodeFromBytes(option.getValue());
			CBORObject authority = cri.get(1);
			if (cri.size() != 2 || cri.get(0).AsInt32() != SCHEME_ID_COAP || authority.size() > 2) {
				throw new IllegalArgumentException("only a coap scheme, an IP address and a port are supported");
			}
			InetAddress host = InetAddress.getByAddress(authority.get(0).GetByteString());
			int port = authority.size() == 2 ? authority.get(1).AsInt32() : CoAP.DEFAULT_COAP_PORT;
			return new InetSocketAddress(host, port);
		} catch (UnknownHostException | RuntimeException e) {
			LOGGER.warn("Ignoring Reply-From option {}: {}", option.toValueString(), e.getMessage());
			return null;
		}
	}
}
