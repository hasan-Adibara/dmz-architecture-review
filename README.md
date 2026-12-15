# DMZ Architecture Review: designed for packets, populated by processes

A DMZ is not a place. It is a set of promises. After twelve years of reviewing perimeter architectures at telco and enterprise scale, my thesis is this: the DMZ fails not where the firewall rulebase is wrong but where the architecture quietly assumes the DMZ hosts will never be compromised. Every serious DMZ I have broken shared one trait -- the design was drawn for a network that contains attackers' packets, not attackers' processes. Once code executes on a DMZ host, the diagram stops mattering and the actual trust relationships take over.

## The peacetime ledger: a mental model

The organizing idea I bring to DMZ reviews I call the peacetime ledger: every convenience connection a DMZ host enjoys during normal operations is a debit drawn against the moment of compromise, and the architecture review is an audit of that ledger. Domain join for patching is a debit; management reachability for vendor support is a debit; outbound SMB for a backup agent is a debit. None is flagged at provisioning time because peacetime has no attacks in it -- the connections all behave. The ledger does three jobs. It reframes the review from "are the rules correct" to "what does each allowed flow buy the next occupant of this host," the question the original architects never asked. It explains why DMZ compromise severity varies by an order of magnitude between estates with identical rulebases: the rulebases are the same, the ledgers are not. And it gives remediation a currency -- every debit retired is a measurable reduction in what one web shell purchases.

## Domain membership is the boundary crime

The first test I run is embarrassingly simple: are the DMZ hosts domain-joined? I have found domain-joined DMZ servers at roughly half the enterprises I reviewed, almost always justified as "central patch management" or "the antivirus console requires it." Both are arguments for fixing the patching architecture -- a staged WSUS relay or a per-tier management jump host -- not for dissolving the boundary the DMZ exists to create:

```cmd
nltest /dsgetdc:corp.local   &  wmic computersystem get domain,partofdomain
:: a DC answer from a DMZ host is the whole finding in two lines
```

The meaning underneath: the DMZ's value is measured at the moment of compromise, and every convenience that crosses the line during peacetime is a credential path during wartime -- a domain-joined DMZ host with any visible service account converts the foothold into offline cracking work, so the blast radius of one web shell is bounded only by service-account password entropy.

## Management traffic is where the real map leaks

The most repeatable finding in my history is management traffic sharing IP space with service traffic. Reverse proxy admin consoles, appliance management cards, IPMI on the web farm, the load balancer's web UI -- reachable from the DMZ VLAN itself, or worse, from the same interface. The proof costs one routing probe from a DMZ-positioned vantage. Why does this pattern survive every audit? Because management reachability is peacetime-invisible: it never misbehaves, no alert fires, and the design review that approved it read a diagram that drew the management VLAN as if distance on the page were distance on the wire. The correct pattern is a dedicated management zone reachable only from an admin bastion, with the DMZ hosts having no route to it at all. The observed pattern is usually "the management VLAN was for the other firewall pair," a sentence that reveals the architecture was drawn per-device rather than per-trust-relationship. And management plane reachability means the attacker does not need to escalate on the DMZ host at all -- the admin console of the reverse proxy or the hypervisor management card is frequently a faster and quieter path inward than anything the service software offers.

## Flows: the ones drawn and the ones that exist

Verify every flow in the design document empirically, then hunt for the flows nobody documented. Inbound, the question is whether the reverse proxy tier truly terminates and re-originates connections. If external traffic can route past the proxy to the application tier -- a leftover DNAT, a load balancer in DSR mode, a direct-publish rule added during an outage in 2019 -- the tiering is decorative. Outbound matters more than anyone budgets for: DMZ hosts that can initiate connections to the internal zone (DNS to internal resolvers is nearly universal, and it is a relay and exfiltration channel), SMTP to internal relay, SMB to a file server for "content sync." Each outbound allowance is a command-and-control path by design. Map the actual egress with a flow-based probe set from the DMZ vantage, not by reading the rulebase -- rulebases and reality diverge in the direction of more access:

```bash
# from the DMZ foothold: the egress probe set, in priority order
for p in 53 88 135 389 445 464 5985 3389; do nc -zw2 -d 10.0.10.5 $p && echo "DC reachable on $p"; done
```

## The reverse proxy question

A reverse proxy only separates trust if the backend treats it as untrusted. When the application tier trusts X-Forwarded-For blindly, or authenticates the proxy by source IP while the proxy forwards client-controlled headers, or the proxy passes the client-supplied Host header through to an application that uses it to build absolute URLs or password-reset links, the boundary inverts -- the attacker speaks to the backend through the proxy with the proxy's own credibility attached. Review what the proxy strips, what it sets, and what the backend assumes. Header-handling differentials between proxy and backend are the same class of parser-confusion that makes request smuggling work, and the DMZ is exactly where front-end and back-end meet.

The method: run a listener behind the proxy that echoes the raw request, walk the public surface once, and diff what arrived at the edge against what the backend received.

## Segmentation between DMZ hosts themselves

One tier is not one trust level, and the review checks whether DMZ hosts can reach each other. A web front end that can route directly to the integration server, the batch-processing host, or the database of a neighboring application means the compromise of the weakest public-facing service inherits the exposure of the strongest. Host firewalls or the DMZ firewall pair should constrain east-west traffic inside the tier to the flows the application actually uses. This is the check that separates environments where one web shell is an incident from environments where it is the whole estate. The rule I apply: every DMZ host should be able to answer "which other DMZ hosts can reach me, and why" with an answer that matches a document. The findings triage that keeps the report honest:

| Finding | Proof artifact | Post-compromise consequence | Remediation cost |
|---|---|---|---|
| Domain-joined DMZ host | nltest/DC reachability | credential-bearing foothold | architecture change, staged relay |
| Mgmt plane reachable from DMZ | routing probe | bypass service tier entirely | subnet move, bastion |
| DNAT bypassing the proxy tier | external probe to app tier | tiering decorative | rulebase cleanup |
| Broad DMZ egress to internal | egress probe set | C2 + relay paths by design | allowlist rebuild |
| Unrestricted east-west in tier | inter-host probes | weakest host inherits strongest | host firewall policy |
| Host header forwarded to backend | echo listener diff | password-reset poisoning class | proxy rewrite policy |

Every row is cheap to prove from one foothold and expensive to fix, which is why the review should happen before the attacker runs the same probes without a signed scope.

## The operator decision path

The review forks three times, and each fork has a tempting wrong turn. Fork one: probe from a real DMZ foothold or from a network tap position? The tempting option is the tap or a SPAN port, because it needs no coordination with the application teams. Wrong turn, and a subtle one: a tap observes the flows that exist today, but the review's most valuable answers are about flows that do not exist yet -- whether the DMZ *could* reach a DC. Those are routing and ACL questions, and they need a vantage that originates traffic. The right move is a provisioned test VM in the DMZ, agreed in writing, torn down on a named handoff. Fork two: how wide is the egress probe set? The tempting option is the full top-1000 against internal ranges to "map everything." Wrong turn on two axes -- it is a scan event on any internal SOC's sensors, and the marginal findings beyond the lateral-movement set are noise the report cannot carry. The right move is the eight-port set against the specific internal targets that matter, at low rate, with flow-correlation agreed in advance. The third fork, proxy header testing on production versus staging, resolves by window: the narrow differential set runs on production in a maintenance slot with the application owner on the bridge, broad fuzzing waits for staging with a fidelity-gap note in the report.

## The arithmetic of one web shell

The numbers make the architecture argument better than the diagrams do. Purchase arithmetic: from a domain-joined DMZ host, one web shell buys a machine account (1 credential valid domain-wide), a DC map (2 to 4 addresses recovered inside a minute from cached LDAP/DNS activity), and -- where service accounts are visible -- an offline cracking surface whose size is the service-account password entropy, commonly 10^10 to 10^12 candidates for policy-compliant human choices, crackable in hours on a modest GPU rig. From a correctly tiered DMZ host the same web shell buys one host, one set of local credentials, and a logged deny burst that announces the compromise. That difference -- one host versus a domain foothold -- is the entire business case for the architecture work. Probe volume arithmetic: the egress set (8 ports) against 3 internal targets is 24 TCP connects, under 5 seconds of traffic at conservative pacing -- "probing the DMZ is risky" does not survive contact with that number. Ledger arithmetic from my last three reviews: median peacetime debit count per DMZ host was 6, 4, and 9; estates at 9 needed remediation programs, estates at 4 needed a sprint.

## Opsec and cost accounting

The review is quiet by design, and the accounting is mostly about keeping it that way. The routing probes and egress sets: a handful of TCP connects from one vantage, indistinguishable from a misbehaving application, artifact cost near zero. The nltest and domain queries: visible in DC logs as ordinary machine-account activity from a host that does it every day anyway. The loud steps, ranked: the east-west inter-host probes (a connection fan-out inside the tier that a host-IPS could flag -- paced and whitelisted), any proxy header differentials on production (application-visible, windowed, owner on the bridge), and -- the step with the longest artifact life -- the test vantage itself, a VM in the DMZ that persists after the engagement unless a named handoff decommissions it. What I refuse: no rulebase changes, no proxy reconfiguration even "to test," no exploitation of the DMZ services -- every finding is provable with connectivity probes and one listener.

## Failure modes: how the review misleads

The classic failure is the diagram trap: reviewing the Visio instead of the routing state, and concluding the management plane is separated because the drawing says so -- the recovery is treating every line in the diagram as a claim requiring a probe. The vantage failure is the hardened foothold: the test VM ships with the estate's standard agent stack and host firewall, and the probes return deny everywhere -- an artifact of the test host's own policy, not the DMZ design; the recovery is checking the vantage's own outbound policy before writing a single allow or deny into the report. The asymmetric failure is the return path: the review tests DMZ-initiated flows and misses that an internal system initiates connections into the DMZ (backup agents, monitoring pulls), itself a peacetime ledger debit with credentials flowing the wrong way -- the recovery is asking for both flow directions in the config pull. The documentation failure is the stale exception: every DMZ has a DNAT or bypass rule added during an incident years ago, still present, understood by nobody -- the recovery is requiring a named owner for every cross-boundary rule, and treating "I don't know who added this" as a finding in itself. And the reporting failure: listing the findings as rulebase cleanup items when half of them are architecture decisions -- domain join cannot be fixed with a rule edit.

## Outbound controls and the missing detective layer

Most DMZ reviews obsess over inbound and leave egress at "blocked except what is needed." The honest finding is that egress rules are a decade old and nobody knows which flows are still load-bearing. My recommendation is always the same shape: default-deny egress from DMZ, an explicit allowlist per host per protocol per destination, and logging on everything that crosses. The deeper payoff is detective capability: when a DMZ host is eventually compromised -- at the scale these networks run, "eventually" is the correct tense -- a tight egress allowlist with logging converts the attacker's post-exploitation from quiet to visible. Restricting outbound DNS to named resolvers, blocking direct SMB and RDP from DMZ to internal, and forcing required internal calls through an application-layer gateway cost an afternoon and remove an attacker's entire playbook. The detection surface that survives: denied-flow logs from the DMZ firewall pair as a first-class SIEM source (a compromised host probing its egress produces a deny-burst with a clean signature), unusual destination-IP cardinality per DMZ host, and process-to-connection correlation on the DMZ hosts themselves (Sysmon event 3 with process image, shipped to the SIEM, is the single telemetry that turns a web shell into a detected incident rather than a quiet relay).

One pattern from a telco estate that captures everything above: every individual DMZ design decision was defensible when I traced its change ticket -- domain join for patching, broad egress for the backup agent, management reachability for the vendor's remote support. The architecture that emerged from twelve reasonable decisions was a DMZ in name only. A DMZ is a system property, and nobody owns system properties.

**So the line I give clients: a DMZ is not judged by how hard it is to get into, but by how boring it is to be already inside -- if your public web server can reach a domain controller, you have a lobby with a velvet rope.**

## The dialectic: the strongest defense, stated honestly

The strongest DMZ I have reviewed: every host in its own segment with a deny-by-default east-west policy, nothing domain-joined, credentials held in short-lived vault-issued leases, management reachable only through a bastion that records keystrokes, egress restricted to named destinations per host with full logging, and a reverse proxy that terminates TLS and validates requests before origin contact.

The bypass evolution, each rung from real engagements. Segmentation dies to the flow that was never drawn: the backup job, the monitoring agent -- every DMZ has three undocumented internal destinations, and those are the east-west rules that matter. Reverse proxy validation dies to the path it forwards: the origin that trusts `X-Forwarded-For` for an internal admin check. Egress logging dies to the destination allowlist's staleness: every allowlist contains a destination an attacker can also reach, and callback over an allowed destination is the quietest channel in the design. Where the defense genuinely holds: against the commodity intrusion that scans, exploits, and moves mechanically.

## End-to-end trace: one web shell, from upload to internal pivot

Follow one artifact: a webshell upload on a DMZ web host, and its first ninety minutes.

1. Entry. The attacker abuses a file-upload endpoint and lands an ASPX shell under the web root.
2. Discovery. The shell runs `whoami` (app pool identity, no privileges), then enumerates the local network: ARP cache, routing table, DNS suffix search list.
3. Credential touch. The app pool's process reads its connection string from web.config -- a SQL credential scoped to one database, exactly as the vault design intended.
4. East-west probe. The shell attempts SMB and WMI against two neighbors; the segment's east-west policy denies both, and the denials are logged but not alerted.
5. The undrawn flow. The shell connects to the internal monitoring endpoint on its allowed port -- the flow the architecture permits for agent telemetry -- and posts collected credentials as a fake metric payload.
6. Persistence. The attacker rewrites the shell to trigger only on a specific User-Agent and leaves.

The audit lesson: the segment held at hops 3 and 4, and the breach happened at hop 5 through the one flow everyone trusted. Undocumented allowed flows are where DMZ architecture actually fails.

## Actor tiers: the same segment, three opponents

Script kiddie: lands the commodity shell, runs the standard enumeration toolkit with full command-line noise, and trips every host-based control the segment has.

Organized intrusion set: works the segment slowly -- one command per callback, enumeration via living-off-the-land binaries, credential use limited to the one scoped database account.

Advanced actor: never needs a shell on the DMZ host at all. Nothing lands on the host.

## Detection engineering artifact: Sigma for the undrawn flow

The control that catches hop 5: alert on any DMZ host's outbound connection whose destination-port pairing does not match the host's documented agent behavior. In Sigma:

```yaml
title: DMZ Host Using Allowed Port With Non-Agent Fingerprint
status: experimental
logsource:
category: network_connection
product: firewall # egress flow logs for the DMZ segment
detection:
selection:
src_zone: 'dmz_web'
dst_port: 8443
filter_agent:
process_name: 'monitor-agent.exe' # from host telemetry join
condition: selection and not filter_agent
falsepositives:
- admin troubleshooting sessions initiating manual agent runs
level: high
```

False-positive budget, argued honestly: the join against host-side process telemetry is what makes the rule work -- without it, every manual administrative action on the allowed flow is a false positive.

## What I would hunt next

Two surfaces this topic implies. The flow inventory reconciliation: diff every actual east-west and egress flow against the documented one and grade each undocumented flow by the credentials it could carry -- that diff is the architecture's real map. And the bastion's session broker: where its sessions live, who can create them, and what its own credentials can reach, because the bastion is the most privileged unexamined component in most designs.

## Proof of concept

An offline ledger auditor (`v5-poc/dmz-architecture-review-poc.py`, stdlib only, no packets) makes the peacetime ledger countable on embedded fixtures: it walks three DMZ host posture records, prices every convenience connection (domain join, management reachability, broad egress, undocumented flows) as a debit, and ranks the remediation queue by ledger size (web01 at 5 debits leads). It runs the probe arithmetic -- 8-port egress set x 3 internal targets = 24 TCP connects, under 5 seconds of traffic -- and diffs actual flows against the design document, printing the undrawn flows where the segment actually breaks (5 of 9 allowed flows have no drawing and no owner). Verified output:

```
LEDGER: 3 DMZ hosts audited -> debits below
  web01: domain-joined, mgmt-plane reachable, broad egress, ... -> debit count 5
  highest ledger: web01 (5) -> remediate first
PROBE MATH: egress set 8 ports x 3 targets = 24 TCP connects
  at 200 ms pacing = under 5 s of traffic
UNDRAWN FLOWS: 9 allowed flows checked, 5 absent from the design
  web01 -> 10.0.10.5:445   NOT DRAWN
VERDICT: retire domain join and the 5 undrawn flows first; the
  segment's fate is decided by the flows nobody owns.
```

## The lab

`v5-lab/dmz-architecture-review-lab.yml` is the paper-first drill -- no packets until the ledger is written. Build host posture fixtures from the config pull (domain membership, management reachability, egress class, documented versus actual flows), run the actual-minus-documented diff, and require a named owner or a deletion for every undrawn flow. Then tabletop the one-web-shell exercise per host with two columns -- correctly tiered versus domain-joined -- so the architecture argument lands as arithmetic, not opinion.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### Where it breaks at scale
Tiered-architecture review finds the classic errors; the senior surface is *residual connectivity* — the legacy flat link nobody documented, the management tunnel created for one project in 2019, the replication traffic that punches through tiers because a vendor demanded it. Architecture diagrams are aspirations; the senior review empirically diffs the diagram against the forwarding tables, and the diff is the finding.

### The advanced variant
Two disciplines past the diagram review: *failure-mode architecture* — what the design does when the WAF fails open, when the AV pair goes down, when the load balancer's health check marks a backend dead (each failure mode is a temporary trust decision, and attackers do not respect change windows) — and *asset-lifecycle pressure* — which DMZ hosts are EoL, which have no patch path, and what their exposure window is worth in adversary terms. The advanced review prices every residual link in attack-path currency: what does this link let a DMZ compromise become?

### The hand-off
The empirical validation method is `network-segmentation-review`; the EoL-exposure pricing pairs with `vulnerability-management-playbook`; the device hardening that backs the design is `cisco-ios-hardening`.
