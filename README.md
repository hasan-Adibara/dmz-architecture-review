# DMZ Architecture Review

The DMZ review answers one question: when the internet-facing host is compromised, what actually stops the attacker? Architecture documents describe the intent; the review measures the boundary empirically, flow by flow. This is written from engagements where the DMZ was the designed point of first compromise and where the quality of the architecture determined whether the engagement produced one finding or a domain takeover.

## The tiering test that fails most often

Start with the trust boundary in its purest form: are DMZ hosts domain-joined? Domain membership on a public-facing host means the host authenticates to the domain, pulls GPOs, and holds a machine account that domain controllers trust. That single design decision converts a web server RCE into a domain-credential-bearing foothold, and it contradicts the DMZ concept by definition. I have found domain-joined DMZ hosts at roughly half the enterprises I reviewed, usually justified by "central patch management", which is an argument for fixing the patching architecture, not for breaking the boundary.

The second tiering test is where the management traffic lives. Management interfaces of DMZ devices (the web server's admin panel, the reverse proxy's console, the appliance management cards) on the same VLAN or the same IP space as service traffic is the most repeat finding in my history, and the cheapest to prove: a routing probe from a DMZ- positioned vantage to the management IP. The proper pattern is a separate management zone reachable only from the admin bastion; the observed pattern is "the management VLAN was for the other firewall pair".

## Flows: inbound, outbound, and the ones nobody drew

Verify every flow in the design document empirically, then hunt for the flows nobody documented. Inbound: does the reverse proxy or load balancer tier actually terminate and re-originate connections, or does a path exist where external traffic routes deeper (a NAT rule left from a migration, a second VIP pointing directly at an application server)? Outbound is the underrated half: what can a compromised DMZ host initiate? Egress filtering from DMZ to internal and to the internet, and the logging of what leaves. A DMZ host that can reach the internet on 443 unlogged has a full C2 channel; one that can reach internal DNS and a file share has a pivot channel. Both are findings even when every inbound rule is perfect, because containment was the entire point of the tier.

Cloud-hybrid estates need the DMZ concept translated, not abandoned: VPC/VNet placement, security groups as the new rulebase, transit routing that quietly connects a "DMZ" subnet to an internal transit hub, and the load balancer in front that makes everything look terminated-and-safe in diagrams. The SG rulebase review follows the same method as the firewall rulebase: shadowed rules, 0.0.0.0/0 remnants, and groups whose membership exceeds their name.

## Reverse proxy and front-door tier specifics

The proxy tier deserves its own pass because it concentrates trust. Review header handling (does it strip or pass through hop-by-hop and internal headers, does X-Forwarded-For get trusted downstream, can a client inject an X-Real-IP that the backend uses for access control), the routing table for internal targets exposed through external hostnames (the classic "api-internal" vhost reachable from outside because a default server block catches everything), and certificate sprawl - a front-door tier holding certs for internal hostnames means the proxy knows names the external namespace should never reveal, and a config disclosure bug on that tier leaks the internal map.

Also test the failure mode: what happens when the backend is down? Error pages that leak backend hostnames, stack traces, and LB pool names are reconnaissance gold, and they come free with any service outage you are allowed to observe.

## Reporting by blast radius

Architecture findings get rated by what the boundary failure enables, not by rule count. "DMZ host can reach DC on 445" is not a networking footnote; it is the precondition for the entire internal attack chain, and the report should say so with the ATT&CK chain it enables (T1021 lateral movement, T1550 alternate authentication material). The strongest deliverable is a flow table: documented versus observed for every flow, with the enforcement point named for each observed flow. When the client's own table has an observed flow with no enforcement point, you have found the report's headline, and no scanner would have.

Scope and authorization. Architecture review combines document review with active verification from controlled vantage points; every vantage point (test host in the DMZ, guest segment, bastion) must be provisioned by the client and approved in writing, and no review includes exploitation of the public-facing hosts themselves unless separately scoped.