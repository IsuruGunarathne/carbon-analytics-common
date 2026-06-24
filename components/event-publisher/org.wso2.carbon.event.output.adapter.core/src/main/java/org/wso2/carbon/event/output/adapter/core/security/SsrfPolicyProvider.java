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

/**
 * Validates a URL's host against the network-security (SSRF) policy. The implementation is
 * provided at runtime by carbon-apimgt over OSGi. When no implementation is bound, callers
 * MUST preserve pre-existing behavior (no-op) — this contract is fail-open, not fail-closed,
 * so standalone analytics with legitimate private brokers keeps working.
 */
public interface SsrfPolicyProvider {

    /**
     * @param url          the URL whose host should be policed (scheme is ignored by the policy)
     * @param tenantDomain the tenant whose per-tenant policy applies, or the super-tenant domain
     * @throws SsrfPolicyViolationException if the host is blocked by the policy
     */
    void validate(String url, String tenantDomain) throws SsrfPolicyViolationException;
}
