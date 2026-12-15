/*******************************************************************************
 * Copyright (c) 2020 Bosch IO GmbH and others.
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
 *    Bosch IO GmbH - derived from org.eclipse.californium.proxy
 ******************************************************************************/

package org.eclipse.californium.proxy2.resources;

import java.net.InetSocketAddress;
import java.net.URI;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import org.eclipse.californium.core.coap.CoAP.ResponseCode;
import org.eclipse.californium.core.coap.MediaTypeRegistry;
import org.eclipse.californium.core.coap.CoAP.Type;
import org.eclipse.californium.core.coap.MessageObserverAdapter;
import org.eclipse.californium.core.coap.Request;
import org.eclipse.californium.core.coap.Response;
import org.eclipse.californium.core.coap.option.IntegerOption;
import org.eclipse.californium.core.coap.option.StandardOptionRegistry;
import org.eclipse.californium.core.network.Exchange;
import org.eclipse.californium.proxy2.ClientEndpoints;
import org.eclipse.californium.proxy2.Coap2CoapTranslator;
import org.eclipse.californium.proxy2.CoapUriTranslator;
import org.eclipse.californium.proxy2.TranslationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Resource that forwards a coap request with the proxy-uri, proxy-scheme,
 * URI-host, or URI-port option set to the desired coap server.
 */
public class ProxyCoapClientResource extends ProxyCoapResource {

	static final Logger LOGGER = LoggerFactory.getLogger(ProxyCoapClientResource.class);

	/**
	 * Maps scheme to client endpoints.
	 */
	private Map<String, ClientEndpoints> mapSchemeToEndpoints = new HashMap<>();
	/**
	 * Coap2Coap translator.
	 */
	private Coap2CoapTranslator translator;

	/**
	 * Create proxy resource for outgoing coap-requests.
	 * 
	 * @param name name of the resource
	 * @param visible visibility of the resource
	 * @param accept accept CON request before forwarding the request
	 * @param translator translator for coap2coap messages. {@code null} to use
	 *            default implementation {@link Coap2CoapTranslator}.
	 * @param endpointsList list of client endpoints for outgoing requests
	 */
	public ProxyCoapClientResource(String name, boolean visible, boolean accept, Coap2CoapTranslator translator,
			ClientEndpoints... endpointsList) {
		// set the resource hidden
		super(name, visible, accept);
		getAttributes().setTitle("Forward the requests to a CoAP server.");
		this.translator = translator != null ? translator : new Coap2CoapTranslator();
		for (ClientEndpoints endpoints : endpointsList) {
			this.mapSchemeToEndpoints.put(endpoints.getScheme(), endpoints);
		}
	}

	@Override
	public void handleRequest(final Exchange exchange) {
		Request incomingRequest = exchange.getRequest();
		LOGGER.debug("ProxyCoapClientResource forwards {}", incomingRequest);

		try {
			// create the new request from the original
			InetSocketAddress exposedInterface = translator.getExposedInterface(incomingRequest);
			URI destination = translator.getDestinationURI(incomingRequest, exposedInterface);
			Request outgoingRequest = translator.getRequest(destination, incomingRequest);
			// execute the request
			if (outgoingRequest.getDestinationContext() == null) {
				exchange.sendResponse(new Response(ResponseCode.INTERNAL_SERVER_ERROR));
				throw new NullPointerException("Destination is null");
			}
			// The Multicast-Timeout option is meant for the proxy only
			IntegerOption multicastTimeout = outgoingRequest.getOptions()
					.getOtherOption(StandardOptionRegistry.MULTICAST_TIMEOUT);
			if (multicastTimeout != null) {
				outgoingRequest.getOptions().clearOtherOption(multicastTimeout);
			}
			if (outgoingRequest.isMulticast()) {
				forwardGroupRequest(exchange, outgoingRequest, multicastTimeout);
				return;
			}
			CacheKey cacheKey = null;
			CacheResource cache = getCache();
			if (cache != null) {
				cacheKey = new CacheKey(outgoingRequest.getCode(), destination, outgoingRequest.getOptions().getAccept(), outgoingRequest.getPayload());
				Response response = cache.getResponse(cacheKey);
				StatsResource statsResource = getStatsResource();
				if (statsResource != null) {
					statsResource.updateStatistics(destination, response != null);
				}
				if (response != null) {
					LOGGER.info("Cache returned {}", response);
					exchange.sendResponse(response);
					return;
				}
			}
			LOGGER.debug("Sending proxied CoAP request to {}", outgoingRequest.getDestinationContext());
			if (accept) {
				exchange.sendAccept();
			}

			outgoingRequest
					.addMessageObserver(
							new ProxySendResponseMessageObserver(translator, exchange, cacheKey, cache, this, null));
			ClientEndpoints endpoints = mapSchemeToEndpoints.get(outgoingRequest.getScheme());
			endpoints.sendRequest(outgoingRequest);
		} catch (TranslationException e) {
			LOGGER.debug("Proxy-uri option malformed: {}", e.getMessage());
			Response response = new Response(Coap2CoapTranslator.STATUS_FIELD_MALFORMED);
			response.setPayload(e.getMessage());
			exchange.sendResponse(response);
		} catch (Exception e) {
			LOGGER.warn("Failed to execute request: {}", e.getMessage(), e);
			exchange.sendResponse(new Response(ResponseCode.INTERNAL_SERVER_ERROR));
		}
	}

	/**
	 * Forward a request to a group of servers using multicast. The response of
	 * each server is sent back to the client, until the time in the
	 * Multicast-Timeout option is over. The cache is not used, since it holds a
	 * single response for each request.
	 * 
	 * @param exchange exchange with the client
	 * @param outgoingRequest request to send to the group
	 * @param multicastTimeout Multicast-Timeout option of the client's request,
	 *            or {@code null}, if missing
	 * @see <a href=
	 *      "https://datatracker.ietf.org/doc/html/draft-ietf-core-groupcomm-proxy-07#section-5.2.1"
	 *      target= "_blank">Request Processing at the Proxy</a>
	 */
	private void forwardGroupRequest(Exchange exchange, Request outgoingRequest, IntegerOption multicastTimeout) {
		if (multicastTimeout == null) {
			LOGGER.debug("Multicast-Timeout option missing in group request");
			Response response = new Response(ResponseCode.BAD_REQUEST);
			response.getOptions().addOption(StandardOptionRegistry.MULTICAST_TIMEOUT.create(0));
			response.setPayload("Please use Multicast-Timeout");
			exchange.sendResponse(response);
			return;
		}

		// Set exchange to not close after first response
		exchange.setMultiResponse(true);
		// The servers may delay their responses, so acknowledge the request now
		exchange.sendAccept();

		outgoingRequest.setType(Type.NON);
		outgoingRequest.addMessageObserver(
				new ProxySendResponseMessageObserver(translator, exchange, null, null, this, multicastTimeout));
		LOGGER.debug("Sending proxied CoAP group request to {}", outgoingRequest.getDestinationContext());
		// Use the default endpoint, since a pool takes back its endpoints after
		// the first response
		outgoingRequest.send();
	}

	@Override
	public CoapUriTranslator getUriTranslater() {
		return translator;
	}

	@Override
	public Set<String> getDestinationSchemes() {
		return Collections.unmodifiableSet(mapSchemeToEndpoints.keySet());
	}

	private static class ProxySendResponseMessageObserver extends MessageObserverAdapter {

		private final Coap2CoapTranslator translator;
		private final Exchange incomingExchange;
		private final CacheKey cacheKey;
		private final CacheResource cache;
		private final ProxyCoapResource baseResource;
		/**
		 * Multicast-Timeout option of a group request. {@code null} for other
		 * requests.
		 */
		private final IntegerOption multicastTimeout;
		private final long startNanos = System.nanoTime();

		private ProxySendResponseMessageObserver(Coap2CoapTranslator translator, Exchange incomingExchange,
				CacheKey cacheKey, CacheResource cache, ProxyCoapResource baseResource,
				IntegerOption multicastTimeout) {
			this.translator = translator;
			this.incomingExchange = incomingExchange;
			this.cacheKey = cacheKey;
			this.cache = cache;
			this.baseResource = baseResource;
			this.multicastTimeout = multicastTimeout;
		}

		/**
		 * Check, if the client still accepts responses.
		 * 
		 * @return {@code false}, if the time in the Multicast-Timeout option of
		 *         a group request is over, {@code true}, otherwise
		 */
		private boolean isClientWaiting() {
			if (multicastTimeout == null) {
				return true;
			}
			long elapsedNanos = System.nanoTime() - startNanos;
			return elapsedNanos < TimeUnit.SECONDS.toNanos(multicastTimeout.getLongValue());
		}

		@Override
		public void onResponse(Response incomingResponse) {
			if (!isClientWaiting()) {
				ProxyCoapClientResource.LOGGER.debug("Ignoring late response {}", incomingResponse);
				return;
			}
			// Get the address first, a too large response is replaced below
			InetSocketAddress server = incomingResponse.getSourceContext().getPeerAddress();
			int size = incomingResponse.getPayloadSize();
			if (!baseResource.checkMaxResourceBodySize(size)) {
				incomingResponse = new Response(ResponseCode.BAD_GATEWAY);
				incomingResponse.setPayload("CoAP response of " + size + " bytes exceeds maximum support size of "
						+ baseResource.getMaxResourceBodySize() + " bytes!");
				incomingResponse.getOptions().setContentFormat(MediaTypeRegistry.TEXT_PLAIN);
			}
			if (cache != null) {
				cache.cacheResponse(cacheKey, incomingResponse);
			}
			ProxyCoapClientResource.LOGGER.debug("ProxyCoapClientResource received {}", incomingResponse);

			Response outgoingResponse = translator.getResponse(incomingResponse);
			if (multicastTimeout != null) {
				// Tell the client which server the response comes from
				// https://datatracker.ietf.org/doc/html/draft-ietf-core-groupcomm-proxy-07#section-3
				outgoingResponse.getOptions().addOption(ReplyFromOption.create(server));
				// Retransmission supports only one response for each request
				outgoingResponse.setType(Type.NON);
			}
			incomingExchange.sendResponse(outgoingResponse);
		}

		@Override
		public void onReject() {
			fail(ResponseCode.SERVICE_UNAVAILABLE);
			ProxyCoapClientResource.LOGGER.debug("Request rejected");
		}

		@Override
		public void onTimeout() {
			fail(ResponseCode.GATEWAY_TIMEOUT);
			ProxyCoapClientResource.LOGGER.debug("Request timed out.");
		}

		@Override
		public void onCancel() {
			fail(ResponseCode.SERVICE_UNAVAILABLE);
			ProxyCoapClientResource.LOGGER.debug("Request canceled");
		}

		@Override
		public void onSendError(Throwable e) {
			fail(ResponseCode.SERVICE_UNAVAILABLE);
			ProxyCoapClientResource.LOGGER.warn("Send error", e);
		}

		private void fail(ResponseCode response) {
			if (isClientWaiting()) {
				incomingExchange.sendResponse(new Response(response));
			}
		}
	}
}
