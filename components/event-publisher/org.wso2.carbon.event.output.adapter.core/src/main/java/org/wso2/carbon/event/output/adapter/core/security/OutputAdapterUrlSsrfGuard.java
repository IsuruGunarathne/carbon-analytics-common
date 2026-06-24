/*
 * Copyright (c) 2026, WSO2 Inc. (http://www.wso2.org) All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations under the License.
 */
package org.wso2.carbon.event.output.adapter.core.security;

import org.wso2.carbon.event.output.adapter.core.OutputEventAdapterConfiguration;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Validates output-adapter URL/host properties against the SSRF policy before the server opens an
 * outbound connection. Pure JDK; no-ops when {@code provider == null}. Mirrors the userstore
 * {@code JdbcConnectionUrlSsrfGuard}: validate every host of multi-endpoint values; fail closed only
 * when the value is networked but no host can be parsed; skip values with no network authority.
 */
public final class OutputAdapterUrlSsrfGuard {

    /** Property keys (across all output adapters) whose value carries a remote host/URL. */
    private static final Set<String> URL_KEYS = new HashSet<>(Arrays.asList(
            "http.url", "url", "websocket.server.url", "oauth.url",
            "receiverURL", "authenticatorURL",
            "java.naming.provider.url", "meta.broker.list", "hosts"));

    /** Keys whose value is a DataPublisher multi-endpoint set: {ep},{ep} (LB) or ep|ep (failover). */
    private static final Set<String> MULTI_ENDPOINT_KEYS = new HashSet<>(Arrays.asList(
            "receiverURL", "authenticatorURL"));

    private OutputAdapterUrlSsrfGuard() {
    }

    /** Validate every URL-bearing static property of an adapter config (used by the deploy/test gates). */
    public static void assertConfigUrlsAllowed(OutputEventAdapterConfiguration config,
            SsrfPolicyProvider provider, String tenantDomain) throws SsrfPolicyViolationException {
        if (provider == null || config == null || config.getStaticProperties() == null) {
            return;
        }
        for (Map.Entry<String, String> e : config.getStaticProperties().entrySet()) {
            assertUrlValueAllowed(e.getKey(), e.getValue(), provider, tenantDomain);
        }
    }

    /** Validate a single property value (also used by the per-event http/soap publish gates). */
    public static void assertUrlValueAllowed(String key, String value, SsrfPolicyProvider provider,
            String tenantDomain) throws SsrfPolicyViolationException {
        if (provider == null || key == null || value == null
                || value.trim().isEmpty() || !URL_KEYS.contains(key)) {
            return;
        }
        for (String hostPort : extractHosts(key, value.trim())) {
            provider.validate("https://" + hostPort, tenantDomain);
        }
    }

    private static List<String> extractHosts(String key, String value) throws SsrfPolicyViolationException {
        if (MULTI_ENDPOINT_KEYS.contains(key)) {
            return extractMultiEndpointHosts(value);
        }
        if ("meta.broker.list".equals(key)) {
            return extractBareHostPortList(value);
        }
        if ("hosts".equals(key)) {
            return extractBareHostList(value);
        }
        return extractStandardUriHost(value);
    }

    /** scheme://host[:port][/...] -> [host[:port]]; [] when no network authority; throws if networked-but-opaque. */
    private static List<String> extractStandardUriHost(String value) throws SsrfPolicyViolationException {
        List<String> out = new ArrayList<>();
        String host = parseHost(value);
        if (host != null) {
            out.add(host);
        } else if (value.contains("://")) {
            throw new SsrfPolicyViolationException(
                    "Could not extract a host from a networked URL property value: " + value);
        }
        return out;
    }

    private static List<String> extractMultiEndpointHosts(String value) throws SsrfPolicyViolationException {
        List<String> out = new ArrayList<>();
        for (String token : value.split("[,|]")) {
            String t = token.trim();
            if (t.startsWith("{") && t.endsWith("}")) {
                t = t.substring(1, t.length() - 1).trim();
            }
            if (!t.isEmpty()) {
                out.addAll(extractStandardUriHost(t));
            }
        }
        return out;
    }

    /** host1:port1,host2:port2 (kafka); handles [IPv6] literals and strips userinfo. */
    private static List<String> extractBareHostPortList(String value) {
        List<String> out = new ArrayList<>();
        for (String token : value.split(",")) {
            String t = token.trim();
            if (t.isEmpty()) {
                continue;
            }
            String host = hostFromBareAuthority(t);
            if (!host.isEmpty()) {
                out.add(host);
            }
        }
        return out;
    }

    /** Extract the host literal from a bare host[:port] token: strips userinfo, keeps an [IPv6] literal. */
    private static String hostFromBareAuthority(String token) {
        String t = token.trim();
        int at = t.lastIndexOf('@');
        if (at >= 0) {
            t = t.substring(at + 1);
        }
        if (t.startsWith("[")) {
            int end = t.indexOf(']');
            return (end > 0) ? t.substring(0, end + 1) : t;
        }
        int colon = t.lastIndexOf(':');
        return (colon > 0) ? t.substring(0, colon) : t;
    }

    /** host1,host2 (cassandra). */
    private static List<String> extractBareHostList(String value) {
        List<String> out = new ArrayList<>();
        for (String token : value.split(",")) {
            String t = token.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }

    /** Returns host[:port] from a scheme://authority URI, or null when there is no host authority. */
    private static String parseHost(String value) {
        try {
            URI uri = new URI(value);
            String host = uri.getHost();
            if (host == null || host.isEmpty()) {
                return null;
            }
            return (uri.getPort() > 0) ? host + ":" + uri.getPort() : host;
        } catch (URISyntaxException e) {
            return null;
        }
    }
}
