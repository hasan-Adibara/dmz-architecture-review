# DMZ Architecture Review: designed for packets, populated by processes

The DMZ is not a place, it is a set of promises, and after twelve years of reviewing perimeter architectures at telco and enterprise scale my thesis is this: the DMZ fails not where the firewall rulebase is wrong but where the architecture quietly assumes the DMZ hosts will never be compromised. Every serious DMZ I have broken shared one trait -- the design was drawn for a network that contains attackers' packets, not attackers' processes. Once code executes on a DMZ host, the document stops mattering and the actual trust relationships take over. The review's job is to find those relationships before an attacker maps them.

## Domain membership is the boundary crime

The first test I run is embarrassingly simple: are the DMZ hosts domain-joined? A domain-joined internet-facing host pulls GPOs, authenticates to domain controllers, holds a machine account, and caches domain credentials. That one decision converts any web shell into a domain-credential-bearing foothold and hands the attacker a valid machine account plus a map of the domain controllers from the host's own LDAP and DNS activity. I have found domain-joined DMZ servers at roughly half the enterprises I reviewed, almost always justified as "central patch management" or "the antivirus console requires it." Both are arguments for fixing the patching architecture -- a staged WSUS relay or a per-tier management jump host -- not for dissolving the boundary the DMZ exists to create. The verification is one command from the supposed-DMZ vantage:

```cmd
nltest /dsgetdc:corp.local   &  wmic computersystem get domain,partofdomain
:: a DC answer from a DMZ host is the whole finding in two lines
```

The second-order meaning: the DMZ's value is measured at the moment of compromise, and every convenience that crosses the boundary during peacetime is a credential path during wartime.

## Management traffic is where the real map leaks

The most repeatable finding in my history is management traffic sharing IP space with service traffic. Reverse proxy admin consoles, appliance management cards, IPMI on the web farm, the load balancer's web UI -- reachable from the DMZ VLAN itself, or worse, from the same interface. The proof costs one routing probe from a DMZ-positioned vantage. The correct pattern is a dedicated management zone reachable only from an admin bastion, with the DMZ hosts having no route to it at all. The observed pattern is usually "the management VLAN was for the other firewall pair," a sentence that reveals the architecture was drawn per-device rather than per-trust-relationship. Second order: management plane reachability means the attacker does not need to escalate on the DMZ host at all -- the admin console of the reverse proxy or the hypervisor management card is frequently a faster and quieter path inward than anything the service software offers.

## Flows: the ones drawn and the ones that exist

Verify every flow in the design document empirically, then hunt for the flows nobody documented. Inbound, the question is whether the reverse proxy tier truly terminates and re-originates connections. If external traffic can route past the proxy to the application tier -- a leftover DNAT, a load balancer in DSR mode, a direct-publish rule added during an outage in 2019 -- the tiering is decorative. Outbound matters more than anyone budgets for: DMZ hosts that can initiate connections to the internal zone (DNS to internal resolvers is nearly universal, and it is a relay and exfiltration channel), SMTP to internal relay, SMB to a file server for "content sync." Each outbound allowance is a command-and-control path that exists by design. Map the actual egress with a flow-based probe set from the DMZ vantage, not by reading the rulebase -- rulebases and reality diverge in the direction of more access, never less:

```bash
# from the DMZ foothold: the egress probe set, in priority order
for p in 53 88 135 389 445 464 5985 3389; do nc -zw2 -d 10.0.10.5 $p && echo "DC reachable on $p"; done
```

## The reverse proxy trust question

A reverse proxy is a trust boundary only if the backend treats it as untrusted. When the application tier trusts X-Forwarded-For blindly, or authenticates the proxy by source IP while the proxy forwards client-controlled headers, or the proxy passes the client-supplied Host header through to an application that uses it to build absolute URLs or password-reset links, the boundary inverts -- the attacker speaks to the backend through the proxy with the proxy's own credibility attached. Review what the proxy strips, what it sets, and what the backend assumes. Header-handling differentials between proxy and backend (duplicate headers, underscore versus dash normalization, hop-by-hop stripping) are the same class of parser-confusion that makes request smuggling work, and the DMZ is exactly where front-end and back-end meet. The method: run a listener behind the proxy that echoes the raw request, walk the public surface once, and diff what arrived at the edge against what the backend received -- the delta is the undocumented application-facing API.

## Segmentation between DMZ hosts themselves

One tier is not one trust level, and the review checks whether DMZ hosts can reach each other. A web front end that can route directly to the integration server, the batch-processing host, or the database of a neighboring application means the compromise of the weakest public-facing service inherits the exposure of the strongest. Host firewalls or the DMZ firewall pair should constrain east-west traffic inside the tier to the flows the application actually uses -- the front end talks to the app server on defined ports, and nothing else. On engagements this is the check that separates environments where one web shell is an incident from environments where it is the whole estate. The rule I apply: every DMZ host should be able to answer the question "which other DMZ hosts can reach me, and why" with an answer that matches a document. The findings triage that keeps the report honest:

| Finding | Proof artifact | Post-compromise consequence | Remediation cost |
|---|---|---|---|
| Domain-joined DMZ host | nltest/DC reachability | credential-bearing foothold | architecture change, staged relay |
| Mgmt plane reachable from DMZ | routing probe | bypass service tier entirely | subnet move, bastion |
| DNAT bypassing the proxy tier | external probe to app tier | tiering decorative | rulebase cleanup |
| Broad DMZ egress to internal | egress probe set | C2 + relay paths by design | allowlist rebuild |
| Unrestricted east-west in tier | inter-host probes | weakest host inherits strongest | host firewall policy |
| Host header forwarded to backend | echo listener diff | password-reset poisoning class | proxy rewrite policy |

The second-order reading: every row is cheap to prove from one foothold and expensive to fix, which is exactly why the review should happen before the attacker runs the same probes without a signed scope.

## Outbound controls and the missing detective layer

Most DMZ reviews obsess over inbound and leave egress at "blocked except what is needed." The honest finding is that egress rules are a decade old and nobody knows which flows are still load-bearing. My recommendation is always the same shape: default-deny egress from DMZ, an explicit allowlist per host per protocol per destination, and logging on everything that crosses. The second-order meaning is detective capability: when a DMZ host is eventually compromised -- and at the scale these networks run, "eventually" is the correct tense -- a tight egress allowlist with logging converts the attacker's post-exploitation from quiet to visible. Restricting outbound DNS to named resolvers, blocking direct SMB and RDP from DMZ to internal, and forcing any required internal calls through an application-layer gateway are three controls that cost an afternoon and remove an attacker's entire playbook. The detection surface that survives: denied-flow logs from the DMZ firewall pair as a first-class SIEM source (a compromised host probing its egress produces a deny-burst with a clean signature), unusual destination-IP cardinality per DMZ host, and process-to-connection correlation on the DMZ hosts themselves (Sysmon event 3 network connection with process image, shipped to the SIEM, is the single telemetry that turns a web shell into a detected incident rather than a quiet relay).

A field note that captures the pattern: on one telco estate, every individual DMZ design decision was defensible when I traced its change ticket -- domain join for patching, broad egress for the backup agent, management reachability for the vendor's remote support. The architecture that emerged from twelve reasonable decisions was a DMZ in name only, and no single ticket was the problem. The DMZ is a system property, and nobody owns system properties; that ownership gap is the real finding in nearly every review I write.

The quotable version I give clients: **A DMZ is not judged by how hard it is to get into, but by how boring it is to be already inside -- if your public web server can reach a domain controller, you have a lobby with a velvet rope.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
