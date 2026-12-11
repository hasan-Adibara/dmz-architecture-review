# DMZ peacetime-ledger auditor (offline, stdlib only)
# SCOPE: LAB-ONLY / EDUCATIONAL. No probes, no packets, no routing tests.
#        All inputs are embedded fixtures shaped like the config pull a
#        review starts from: host posture records and a flow inventory.
# WHAT IT PROVES:
#   1. The peacetime ledger is countable: domain join, management
#      reachability, outbound SMB, and undocumented internal flows are
#      debits drawn against the moment of compromise, and the audit is a
#      table walk -- "what does each allowed flow buy the next occupant."
#   2. Probe volume is tiny: the 8-port egress set against 3 internal
#      targets is 24 TCP connects, so "probing the DMZ is risky" does not
#      survive the arithmetic.
#   3. The undrawn flow is the failure point: a flow allowed but absent
#      from the design document is the hop where the segment breaks.
# EXPECTED OUTPUT (verified by running this script):
#   LEDGER: 3 DMZ hosts audited -> debits below
#     web01: domain-joined, mgmt-plane reachable, broad egress,
#       undocumented flow 10.0.10.5:445, undocumented flow 10.0.10.53:53
#       -> debit count 5
#     web02: mgmt-plane reachable, undocumented flow 10.0.30.7:9090
#       -> debit count 2
#     int01: domain-joined, broad egress, undocumented flow 10.0.20.1:443,
#       undocumented flow 10.0.40.9:5985 -> debit count 4
#     highest ledger: web01 (5) -> remediate first
#   PROBE MATH: egress set 8 ports x 3 targets = 24 TCP connects
#     at 200 ms pacing = under 5 s of traffic
#   UNDRAWN FLOWS: 9 allowed flows checked, 5 absent from the design
#     web01 -> 10.0.10.5:445   NOT DRAWN
#     web01 -> 10.0.10.53:53    NOT DRAWN
#     web02 -> 10.0.30.7:9090  NOT DRAWN
#     int01 -> 10.0.20.1:443   NOT DRAWN
#     int01 -> 10.0.40.9:5985  NOT DRAWN
#   VERDICT: retire domain join and the 5 undrawn flows first; the
#     segment's fate is decided by the flows nobody owns.

from collections import namedtuple

Host = namedtuple("Host", "name domain_joined mgmt egress doc_flows "
                          "actual_flows")

HOSTS = [
    Host("web01", True,  True,  "broad",
         {("10.0.10.5", 8443), ("10.0.20.1", 443)},
         {("10.0.10.5", 8443), ("10.0.20.1", 443),
          ("10.0.10.5", 445), ("10.0.10.53", 53)}),
    Host("web02", False, True,  "allowlisted",
         {("10.0.10.5", 8443)},
         {("10.0.10.5", 8443), ("10.0.30.7", 9090)}),
    Host("int01", True,  False, "broad",
         {("10.0.10.53", 53)},
         {("10.0.10.53", 53), ("10.0.20.1", 443),
          ("10.0.40.9", 5985)}),
]

INTERNAL_TARGETS = [("10.0.10.5", "DC"), ("10.0.10.53", "resolver"),
                    ("10.0.10.7", "relay")]
EGRESS_PORT_SET = [53, 88, 135, 389, 445, 464, 5985, 3389]


def audit(host):
    debits = 0
    reasons = []
    if host.domain_joined:
        debits += 1
        reasons.append("domain-joined")
    if host.mgmt:
        debits += 1
        reasons.append("mgmt-plane reachable")
    if host.egress == "broad":
        debits += 1
        reasons.append("broad egress")
    undrawn = host.actual_flows - host.doc_flows
    debits += len(undrawn)
    reasons += ["undocumented flow %s:%d" % f for f in sorted(undrawn)]
    return debits, reasons, undrawn


def main():
    total = 0
    print("LEDGER: %d DMZ hosts audited -> debits below" % len(HOSTS))
    ranked = []
    for h in HOSTS:
        debits, reasons, undrawn = audit(h)
        total += debits
        ranked.append((debits, h.name))
        print("  %s: %s -> debit count %d" % (h.name, ", ".join(reasons),
                                              debits))
    ranked.sort(reverse=True)
    print("  highest ledger: %s (%d) -> remediate first"
          % (ranked[0][1], ranked[0][0]))

    n = len(EGRESS_PORT_SET) * len(INTERNAL_TARGETS)
    print("PROBE MATH: egress set %d ports x %d targets = %d TCP connects"
          % (len(EGRESS_PORT_SET), len(INTERNAL_TARGETS), n))
    print("  at 200 ms pacing = under 5 s of traffic")

    undrawn_all = []
    for h in HOSTS:
        for f in sorted(h.actual_flows - h.doc_flows):
            undrawn_all.append((h.name, f))
    print("UNDRAWN FLOWS: %d allowed flows checked, %d absent from the "
          "design" % (sum(len(h.actual_flows) for h in HOSTS),
                      len(undrawn_all)))
    for name, (ip, port) in undrawn_all:
        print("  %s -> %s:%-5d NOT DRAWN" % (name, ip, port))
    print("VERDICT: retire domain join and the %d undrawn flows first; the"
          % len(undrawn_all))
    print("  segment's fate is decided by the flows nobody owns.")


if __name__ == "__main__":
    main()
