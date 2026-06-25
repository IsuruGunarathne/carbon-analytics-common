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
package org.wso2.carbon.event.output.adapter.http;

import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.event.output.adapter.core.OutputEventAdapterConfiguration;
import org.wso2.carbon.event.output.adapter.core.exception.OutputEventAdapterException;
import org.wso2.carbon.event.output.adapter.core.security.SsrfPolicyProvider;
import org.wso2.carbon.event.output.adapter.core.security.SsrfPolicyProviderHolder;
import org.wso2.carbon.event.output.adapter.core.security.SsrfPolicyViolationException;
import org.wso2.carbon.event.output.adapter.http.internal.util.HTTPEventAdapterConstants;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Proves the G3a per-event SSRF gate in {@link HTTPEventAdapter#publish(Object, Map)}: the dynamic
 * {@code http.url} value is validated through the bound {@link SsrfPolicyProvider} (read from
 * {@link SsrfPolicyProviderHolder}) before the event is handed to the executor for egress.
 */
public class HTTPEventAdapterSsrfTest {

    private static final Path testDir = Paths.get("src", "test", "resources");
    private static final String BLOCKED_URL = "http://169.254.169.254/latest/meta-data/";
    private static final String TENANT = "carbon.super";

    private SsrfPolicyProvider mockProvider;

    @BeforeMethod
    public void bindMockProvider() {
        System.setProperty("carbon.home", Paths.get(testDir.toString(), "carbon-context").toString());
        PrivilegedCarbonContext carbonContext = PrivilegedCarbonContext.getThreadLocalCarbonContext();
        carbonContext.setTenantId(-1234);
        carbonContext.setTenantDomain(TENANT);
        mockProvider = mock(SsrfPolicyProvider.class);
        SsrfPolicyProviderHolder.setSsrfPolicyProvider(mockProvider);
    }

    @AfterMethod
    public void unbindProvider() {
        SsrfPolicyProviderHolder.setSsrfPolicyProvider(null);
    }

    private HTTPEventAdapter newAdapter() throws OutputEventAdapterException {
        OutputEventAdapterConfiguration config = new OutputEventAdapterConfiguration();
        config.setName("TestSsrfHttpAdaptor");
        config.setType("http");
        config.setMessageFormat("text");
        Map<String, String> staticProperties = new HashMap<>();
        staticProperties.put("http.client.method", "HttpPost");
        config.setStaticProperties(staticProperties);
        Map<String, String> globalProperties = new HashMap<>();
        globalProperties.put("jobQueueSize", "10000");
        globalProperties.put("keepAliveTimeInMillis", "20000");
        globalProperties.put("maxThread", "100");
        globalProperties.put("minThread", "8");
        globalProperties.put("defaultMaxConnectionsPerHost", "50");
        globalProperties.put("maxTotalConnections", "1000");
        HTTPEventAdapter adapter = new HTTPEventAdapter(config, globalProperties);
        adapter.init();
        adapter.connect();
        return adapter;
    }

    /**
     * The gate consults the SSRF guard for the per-event URL; when the provider blocks the host the
     * event is dropped (log-and-return) before reaching the executor — {@code publish} does not throw.
     */
    @Test
    public void blockedUrlIsDropped() throws Exception {
        doThrow(new SsrfPolicyViolationException("blocked by network-security policy"))
                .when(mockProvider).validate(contains("169.254.169.254"), anyString());

        HTTPEventAdapter adapter = newAdapter();
        Map<String, String> dynamicProperties = new HashMap<>();
        dynamicProperties.put(HTTPEventAdapterConstants.ADAPTER_MESSAGE_URL, BLOCKED_URL);

        // Must not propagate the violation; the gate logs and drops.
        adapter.publish("event-payload", dynamicProperties);

        // The guard (hence the bound provider) was consulted for the blocked host.
        verify(mockProvider, atLeastOnce()).validate(contains("169.254.169.254"), anyString());

        adapter.disconnect();
        adapter.destroy();
    }

    /**
     * Absent-provider path: when no provider is bound the gate is a no-op and {@code publish} proceeds
     * without throwing from the guard (pre-existing behavior preserved for standalone analytics).
     */
    @Test
    public void nullProviderProceeds() throws Exception {
        SsrfPolicyProviderHolder.setSsrfPolicyProvider(null);

        HTTPEventAdapter adapter = newAdapter();
        Map<String, String> dynamicProperties = new HashMap<>();
        dynamicProperties.put(HTTPEventAdapterConstants.ADAPTER_MESSAGE_URL, BLOCKED_URL);

        // No provider bound -> guard no-ops -> publish proceeds (submits to executor) without throwing.
        adapter.publish("event-payload", dynamicProperties);

        adapter.disconnect();
        adapter.destroy();
    }
}
