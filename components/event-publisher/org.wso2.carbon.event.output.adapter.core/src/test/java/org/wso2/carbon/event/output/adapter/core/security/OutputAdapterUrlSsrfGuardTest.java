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

import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.testng.Assert;
import org.testng.annotations.Test;
import org.wso2.carbon.event.output.adapter.core.OutputEventAdapterConfiguration;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class OutputAdapterUrlSsrfGuardTest {

    private SsrfPolicyProvider allowAll() {
        return Mockito.mock(SsrfPolicyProvider.class);
    }

    private SsrfPolicyProvider blockHost(final String blockedHost) throws Exception {
        SsrfPolicyProvider p = Mockito.mock(SsrfPolicyProvider.class);
        Mockito.doAnswer(inv -> {
            String url = inv.getArgument(0);
            if (url.contains(blockedHost)) {
                throw new SsrfPolicyViolationException("blocked by network security access control policy: " + url);
            }
            return null;
        }).when(p).validate(Mockito.anyString(), Mockito.anyString());
        return p;
    }

    @Test
    public void nullProviderIsNoOp() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed("http.url", "http://169.254.169.254/x", null, "t");
    }

    @Test(expectedExceptions = SsrfPolicyViolationException.class)
    public void httpUrlBlockedHostThrows() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "http.url", "http://169.254.169.254:8080/x", blockHost("169.254.169.254"), "t");
    }

    @Test
    public void unknownKeyIsIgnored() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed("http.client.method", "169.254.169.254", p, "t");
        Mockito.verify(p, Mockito.never()).validate(Mockito.anyString(), Mockito.anyString());
    }

    @Test
    public void wso2eventMultiEndpointValidatesEveryHost() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "receiverURL", "{tcp://hostA:7611},{tcp://hostB:7611}", p, "t");
        ArgumentCaptor<String> cap = ArgumentCaptor.forClass(String.class);
        Mockito.verify(p, Mockito.times(2)).validate(cap.capture(), Mockito.eq("t"));
        List<String> urls = cap.getAllValues();
        Assert.assertTrue(urls.get(0).contains("hostA") && urls.get(1).contains("hostB"), urls.toString());
    }

    @Test(expectedExceptions = SsrfPolicyViolationException.class)
    public void wso2eventFailoverBlockedSecondHostThrows() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "authenticatorURL", "ssl://ok:7711|ssl://169.254.169.254:7711", blockHost("169.254.169.254"), "t");
    }

    @Test
    public void kafkaBrokerListValidatesEachHost() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed("meta.broker.list", "h1:9092,h2:9092", p, "t");
        Mockito.verify(p, Mockito.times(2)).validate(Mockito.anyString(), Mockito.anyString());
    }

    @Test
    public void metaBrokerListIpv6KeepsBrackets() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "meta.broker.list", "[::1]:9092,[2001:db8::1]:9092", p, "t");
        ArgumentCaptor<String> cap = ArgumentCaptor.forClass(String.class);
        Mockito.verify(p, Mockito.times(2)).validate(cap.capture(), Mockito.eq("t"));
        List<String> urls = cap.getAllValues();
        Assert.assertTrue(urls.get(0).contains("[::1]"), urls.toString());
        Assert.assertTrue(urls.get(1).contains("[2001:db8::1]"), urls.toString());
    }

    @Test(expectedExceptions = SsrfPolicyViolationException.class)
    public void metaBrokerListStripsUserinfo() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "meta.broker.list", "user:pass@evil.internal:9092", blockHost("evil.internal"), "t");
    }

    @Test(expectedExceptions = SsrfPolicyViolationException.class)
    public void networkedButNoHostFailsClosed() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed("http.url", "http://", allowAll(), "t");
    }

    @Test
    public void cassandraHostsValidatesEachHost() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed("hosts", "h1,h2,h3", p, "t");
        Mockito.verify(p, Mockito.times(3)).validate(Mockito.anyString(), Mockito.anyString());
    }

    @Test
    public void jmsLocalFilePathIsSkipped() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "java.naming.provider.url", "repository/conf/jndi-cp.properties", p, "t");
        Mockito.verify(p, Mockito.never()).validate(Mockito.anyString(), Mockito.anyString());
    }

    @Test(expectedExceptions = SsrfPolicyViolationException.class)
    public void jmsNetworkJndiUrlIsValidated() throws Exception {
        OutputAdapterUrlSsrfGuard.assertUrlValueAllowed(
                "java.naming.provider.url", "ldap://169.254.169.254:389/x", blockHost("169.254.169.254"), "t");
    }

    @Test
    public void configStaticPropsValidatesUrlKeysOnly() throws Exception {
        SsrfPolicyProvider p = allowAll();
        OutputEventAdapterConfiguration cfg = new OutputEventAdapterConfiguration();
        Map<String, String> props = new HashMap<>();
        props.put("http.url", "http://target:8080/x");
        props.put("http.client.method", "HttpPost");
        cfg.setStaticProperties(props);
        OutputAdapterUrlSsrfGuard.assertConfigUrlsAllowed(cfg, p, "t");
        Mockito.verify(p, Mockito.times(1)).validate(Mockito.contains("target"), Mockito.eq("t"));
    }
}
