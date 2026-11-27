# Standards research for the GameBond gateway, router, switch and bonding product

**Date:** 2026-11-27
**Scope:** layers *around* the bonded transport. `rfc-bonding-network-research.md` already covers the transport RFCs (8085, 8084, 6040, 8899, 9743, 9002, 10069, 8684, 8325, 8289/8290, 5880 and others), so they are not repeated here.
**Method:** web research plus an audit of what the code already claims. The code audit uses the capability register in `GameBond.Server/edge/adminsnap.go` and keyword checks across the three repos.

**Confidence labels used below**
- **[V]** read in a source retrieved this session.
- **[K]** from general knowledge, not re-checked this session. Verify before relying on it.

---

## 1. The pasted list, assessed against this codebase

| Item | Verdict | Why |
|---|---|---|
| RFC 8684 MPTCP | **Reference only** | GB03 tunnels IP, so inner TCP is already one connection to the exit and gains nothing from subflows. MPTCP matters only if you proxy TCP rather than tunnel it, or want interoperability with operator hybrid-access kit. The kernel has in-kernel and userspace (mptcpd) path managers [V] if you ever want a comparison baseline. |
| RFC 2544 | **Use narrowly** | Fine as a forwarding-rate, latency and frame-loss harness for the L2/L3 data path. It says nothing about NAT, firewall or tunnel behaviour. For those use RFC 9411 [V] (security devices). For end-to-end TCP use RFC 6349 [K]. For access capacity use RFC 9097 / TR-471 (section 3.5). |
| BBF TR-348 | **Adopt as vocabulary and checklist** | Defines the hybrid CPE (HCPE) plus Hybrid Aggregation Gateway (HAG). This maps one-to-one onto the GameBond client and exit. It names GRE tunnelling and MPTCP as its two transport options [V, secondary sources]. I could not retrieve the TR-348 PDF itself, so read it before quoting requirements. |
| BBF TR-181 | **Low priority** | Only pays off if an ISP or ACS will manage the box. For your own controller, OpenConfig/gNMI is the better fit (section 3.4). |
| OCP SAI | **Skip for now** | SAI is a C API for switch ASICs, designed for SONiC-class data-centre switches [V]. Your edge switch is a user-space gVisor frame switch plus Linux bridge/VXLAN. SAI only matters if you pick a board with a switch ASIC that ships a SAI implementation. |
| Linux DSA / switchdev | **Adopt if you build hardware** | DSA gives each front-panel port its own netdev, with standard bridge and iproute2 tools working on them [V]. nftables flowtable hardware offload also supports DSA [V]. This is the right first question for a hardware platform. |
| OpenConfig + gNMI | **Adopt (read-only first)** | Closest match to what the product lacks (section 3.4). |
| Wi-Fi EasyMesh | **Only if you manage APs** | Not core to bonding. Wi-Fi Alliance **QoS Management** (DSCP policy) matters more, and it uses RFC 8325 as its default mapping [V], which Core already implements. |
| ITU-T G.9807.1 (XGS-PON), DOCSIS, ISO/IEC 11801 | **Skip** | Relevant only if the appliance terminates fibre or cable itself, or you are specifying cabling. The bonded-WAN design uses external modems. |

The pasted answer omits the areas where a real product gap exists: NAT behaviour for gaming, IPv6 CE and transition, management and provisioning, measurement, and regulation. Those are below.

---

## 2. What the code already has (so we do not re-research it)

From the register in `GameBond.Server/edge/adminsnap.go` (states are the code's own claims):

- **Implemented:** VLAN switching (802.1Q access/trunk), LLDP-MED.
- **Partial, substantial:** IGMPv3/MLDv2 snooping, MVR, RSTP (802.1w) with 802.1D compatibility, Q-in-Q, private VLAN, DHCPv4/v6 relay and snooping, DHCPv6 IA_NA and IA_PD, RA Guard, IP source guard, mDNS relay, wired 802.1X with hostapd/RADIUS, MC-LAG over 802.3ad via FRR EVPN-MH, VXLAN/EVPN, ECMP and policy routing, BGP-health failover, CoPP, gateway BFD, RFC 5424/5425 syslog, partial NTP health, sFlow on lab nodes, SNMP on lab nodes.
- **Unsupported (the code says so):** MACsec (802.1AE), PTP, PIM, IS-IS, RPKI, route redistribution policy, TACACS+, MAB, **ZTP**, **admin RBAC**, IPFIX/NetFlow.
- **Keyword checks found nothing for:** UPnP IGD, NAT-PMP, NAT64/464XLAT, YANG/NETCONF/gNMI/OpenConfig, TR-069/181/369, MUD (RFC 8520), CAKE/SQM on LAN egress. The first four rows of section 3.2 and section 3.4 depend on these absences. A keyword miss is not proof, so confirm before building.
- **Cited already:** a large RFC set for the transport (8085, 6040, 8899 etc.), IEC 62439-3 (PRP/HSR), IEEE 802.1CB concepts.

---

## 3. Findings by layer, in priority order

### 3.1 Hybrid-access architecture (the product's category)

| Spec | Status | What it gives you |
|---|---|---|
| **BBF TR-348** Hybrid Access Broadband Network Architecture | Broadband Forum spec [V via secondary sources] | Two deployment scenarios: hybrid CPE alone, or hybrid CPE plus an aggregation gateway in the network. Transport options are L3 overlay (GRE), network-based tunnelling, and L4 multipath (MPTCP). Both ends must reorder so TCP sees an in-order stream. **Use:** write a one-page "GB03 vs TR-348" mapping (HCPE = client, HAG = exit) and a requirements checklist from the PDF. |
| **RFC 8157** GRE Tunnel Bonding | Informational, May 2017 [V] | Prior art for exactly this problem: two bonded GRE tunnels to a Hybrid Access Aggregation Point. Supports only **two** connections and one operator. Useful as a baseline comparison. |
| **RFC 8803** 0-RTT TCP Convert Protocol | Experimental, July 2020 [V] | TCP proxying without tunnels; the sample use is MPTCP. Single administrative domain only. Reused by 3GPP for ATSSS per a secondary source [V]. **Relevance:** only if you want a non-tunnel TCP fast path. |
| **RFC 8743** MAMS | Informational, March 2020 [V] | A control-plane framework for multi-access: client and network "multi-access data proxy" components, with flexible per-application path selection. **Use:** prior art for your path policy and negotiation messages. |
| **3GPP ATSSS** | 5G steering, switching, splitting [K] | Names the standard steering modes (active-standby, smallest delay, load-balancing, priority). Confirm in TS 23.501 before quoting. **Use:** align your policy-mode names with it. |
| **RFC 9484 / RFC 9298** (MASQUE CONNECT-IP / CONNECT-UDP) | Standards Track [V for 9484] | IP-in-HTTP over QUIC/TLS. **Idea, not a recommendation:** an HTTPS-shaped fallback transport for networks that block or throttle custom UDP (hotels, some cellular carriers). Needs a real design review, since it adds a second wire protocol. |
| **RFC 10069** QUIC multipath | Standards Track, Nov 2026 | Already covered in the transport doc. |

**Take-away:** the closest standards to the product are TR-348 (architecture), RFC 8157 (prior art) and MAMS (control plane). None of them requires changing GB03, but TR-348 conformance language and ATSSS mode names are cheap to adopt and help with operator-facing conversations.

### 3.2 Gateway behaviour for games and home users

| Spec | Status | Gap or use |
|---|---|---|
| **RFC 4787** NAT behavioural requirements for UDP (BCP 127) | [V] | Its stated goal is that games and multimedia work through NATs without a relay. It replaces cone/symmetric labels with specific mapping/filtering behaviours. **Gap check:** state the gateway's mapping and filtering behaviour (ideally endpoint-independent mapping), and test it. This directly affects game NAT type. |
| **RFC 6887** PCP, **NAT-PMP** (RFC 6886) [K] | Port mapping protocols | No UPnP/NAT-PMP/PCP in the code. Console and PC games often rely on UPnP. Decide whether to offer a restricted, per-device-approved mapping service. |
| **RFC 8445** ICE [K] | Peer connectivity | Gateway-side relevance is mostly via hairpinning and mapping behaviour in RFC 4787. |
| **IPv6 CE router requirements** | RFC 7084 is still the published RFC; the replacement, `draft-ietf-v6ops-rfc7084bis`, is a working-group draft at revision 08 [V]. RFC 8585 covers transition technologies [V] | Use the draft as the checklist (RA, DHCPv6-PD, ULA, firewall defaults), and re-check status before citing. |
| **NAT64 / 464XLAT** (RFC 6146, RFC 6877) [K] | None in the code | **Relevant to bonding:** some cellular carriers are IPv6-only with NAT64. A bonded cellular leg may need CLAT on the client. Verify which carriers you plan to support. |
| **Encrypted DNS discovery** RFC 9462 (DDR) [V], RFC 9463 (DNR) [title only] | Standards Track | `dnsfilter` exists. A gateway that advertises or proxies encrypted DNS should follow these. DDR restricts discovery to resolvers operated by the same or cooperating entities [V]. |
| **NTS** RFC 8915 [K] | Authenticated NTP | NTP is only health-read today (the code says partial). Configure and secure it, since certificate validation and syslog timestamps depend on time. |
| **nftables flowtable** (incl. hardware offload) | [V] | Software fast path with optional HW offload, DSA-aware. Relevant to forwarding throughput on a Linux gateway; confirm whether the exit uses it. |
| **fq_codel / CAKE (SQM)** | [K] | Core has CoDel/FQ-CoDel on the bulk transmit queue. No sign of SQM on the LAN-facing or WAN-facing kernel egress. Worth checking, as bufferbloat on the real WAN leg is what gamers feel. |
| **RFC 8520** MUD | Proposed Standard, 2019 [V] | A router can fetch a manufacturer profile and enforce it. Translating MUD ACLs into local policy is left to the implementer, and NIST SP 1800-15 gives guidance [V]. Fits your existing per-device policy features. |

### 3.3 Switch and L2 (IEEE)

Current editions seen: 802.1Q-2022 with amendments through 2025, 802.1AX-2020, 802.1X-2020 (a PAR exists for a successor), 802.1AB-2016, and 802.1AE with the 2023 MAC-privacy amendment [V].

- **802.1AE MACsec:** unsupported today. Useful for site-to-site L2 trust. The tunnel already encrypts, so adopt only if you want protected LAN segments or switch uplinks.
- **802.1AX (LACP):** MC-LAG is partial via Linux 802.3ad bonds. Make sure plain LACP interop with vendor switches is tested.
- **802.1X-2020 / MAB:** 802.1X is partial and MAB unsupported. Cheap, and standard in enterprise.
- **TSN family:** 802.1AS-2020, 802.1Qbv, 802.1Qci and 802.1CB are the building blocks [V]. Profiles: 802.1DG automotive (published June 2025 per an IEEE slide) and IEC/IEEE 60802 industrial (technically complete as of July 2025, publication status not confirmed) [V]. These are mostly irrelevant to a bonded-WAN gateway. The exception is **802.1CB frame replication and elimination**, whose idea matches GB03's duplicate-and-first-arrival design. Cite it as the standard analogue, as the code already does with IEC 62439-3.
- **PTP:** unsupported by the code. Skip unless there is a pro-AV or industrial use case (the AES67 profile already references PTP).

### 3.4 Management, telemetry and provisioning (largest feature gap)

| Spec | Status | Recommendation |
|---|---|---|
| **YANG (RFC 7950), NETCONF (RFC 6241), RESTCONF (RFC 8040)** [K] | None in code | RESTCONF has no validate-without-activate [V]; NETCONF is stronger for safe transactions. |
| **OpenConfig + gNMI/gNOI** | OpenConfig is operator-driven YANG models; gNMI covers get/set/subscribe; gNOI covers reboot, OS upgrade, certificates and factory reset [V] | Best fit for one controller managing many appliances. Start with **read-only gNMI Get/Subscribe** over your existing JSON snapshot, then add gNOI for certificates and OS update. Vendor model coverage is uneven [V], so expect custom models for bonding. |
| **BBF TR-181 / TR-369 (USP)** | TR-181 includes TR-471 capacity-metric objects [V]. USP is TR-069's successor [V] | Only if ISPs or an ACS will manage it. Otherwise defer. |
| **ZTP** | Unsupported in the code | Standards-based provisioning options exist, but no source was read this session. The code's own note says there is no authenticated bootstrap flow, so design that first. |
| **RBAC** | Unsupported (single admin level) | Not a standards question, but it blocks EU/US compliance claims (section 3.6). |
| **Flow export** | IPFIX/NetFlow unavailable on the edge; sFlow only on lab nodes | IPFIX is RFC 7011 [K]. Add if you need traffic accounting. |
| **Syslog** | RFC 5424/5425 already implemented | Done. |

### 3.5 Measurement and benchmarking

| Spec | Use |
|---|---|
| **RFC 9097** one-way IP capacity (Proposed Standard, 2021) [V], **TR-471** | Method for measuring maximum IP-layer capacity, intended for infrequent diagnostic runs. TR-471 is the BBF profile of it and TR-181 has data-model objects for it [V]. Use this, not iperf, to size each bonded leg. |
| **RFC 8762 STAMP** (2020) [V] | One-way and round-trip delay, jitter and loss. A standard replacement for the private probe exchange when you need interoperable or auditable numbers. An extension (RFC 10052) was noted in one result. |
| **RFC 9411** [V] | Benchmarking for inline security devices. Use it if the gateway ships firewall/IPS-style features. Requires publishing configuration and any disabled features. |
| **RFC 6349 / RFC 2544** | See section 1. |
| **RFC 8867 / 8868 / 8869** | Already used as experiment harnesses (transport doc). |

### 3.6 Security and regulation (time-sensitive)

Findings from searches; the dates matter because today is 2026-11-27.

- **EU Cyber Resilience Act (Regulation 2024/2847):** reporting obligations under Article 14 **apply since 11 September 2026** to all products with digital elements on the EU market, including those already sold. Reports go via an ENISA single reporting platform: early warning within 24 h, notification within 72 h, final report within 14 days of a fix for exploited vulnerabilities [V]. Most other obligations (essential requirements, CE marking) apply from **11 December 2027** [V]. **Action:** you need a vulnerability-handling and reporting process now, if you sell into the EU.
- **EU Radio Equipment Directive cybersecurity (Art. 3(3)(d)(e)(f)):** applies to radio equipment placed on the market from **1 August 2025**. The EN 18031 family was published in the Official Journal on 30 Jan 2025; **self-assessment is allowed only when the harmonised standards are applied**, and some clauses do not give presumption of conformity [V]. A router is most likely under EN 18031-1; that is my inference, not a quoted source. Check the default-password clauses 6.2.5.x.
- **US Cyber Trust Mark:** the FCC program is moving again. ioXt Alliance was selected as lead administrator on 13 April 2026, and a notice on 27 October 2026 sought comment on mark display, renewals and post-market monitoring [V]. Requirements and the registry are not final [V]. I did not find confirmation that NIST IR 8425 is the baseline, so check it.
- **US FCC Covered List:** one summary reports that on **23 March 2026** the FCC added foreign-produced consumer routers, barring new FCC authorisation for them [V, single secondary summary]. This could decide whether and where a router can be built and sold. **Verify against the FCC order before any planning.**
- **MUD (RFC 8520)** and RA Guard, DHCP snooping and source guard (already partial) are the standards-aligned defences for the IoT-segmentation story.

---

## 4. Recommended order of work

1. **Compliance clock (not engineering optional):** vulnerability intake and 24 h/72 h reporting process; RBAC; ZTP design; check RED/EN 18031 applicability; verify the FCC Covered List claim. *Why first:* dates are already passed or close.
2. **Gaming gateway behaviour:** document and test NAT mapping/filtering against RFC 4787; decide UPnP/NAT-PMP/PCP; test NAT64/464XLAT on IPv6-only cellular carriers; check SQM on real WAN egress.
3. **Measurement:** adopt RFC 9097/TR-471-style capacity measurement for bonded legs and STAMP for delay/loss reporting.
4. **Management:** read-only gNMI over the existing snapshot, then gNOI certificate and OS operations. Defer TR-181/USP.
5. **Architecture mapping:** TR-348 one-pager, ATSSS mode naming, comparison table versus RFC 8157 and MAMS.
6. **L2 extras only on demand:** MAB, MACsec, PTP, TSN profiles.
7. **Hardware platform choice:** ask first whether DSA exposes each port; SAI only with an ASIC that ships it.

---

## 5. What I could not confirm

- TR-348, TR-471 and TR-369 texts were not retrieved; their content here comes from secondary sources, patents and amendment notes.
- No source was retrieved for ATSSS, RFC 6887/8445/6886, RFC 6146/6877, RFC 8915, RFC 7011, RFC 6241/8040/7950, or the TR-181 versus OpenConfig comparison for appliances. Those are **[K]**.
- The router applicability of EN 18031-1, the Cyber Trust Mark's technical baseline, and the Covered List item all need primary-source checks (EUR-Lex, FCC dockets).
- Keyword absence in the code (section 2) was checked by grep only.

## Sources

- [Hybrid Access Networks (TR-348 overview)](https://en.wikipedia.org/wiki/Hybrid_Access_Networks)
- [RFC 8157 GRE Tunnel Bonding](https://www.rfc-editor.org/rfc/rfc8157.html)
- [RFC 8803 0-RTT TCP Convert Protocol](https://datatracker.ietf.org/doc/rfc8803/)
- [RFC 8743 MAMS](https://www.rfc-editor.org/rfc/rfc8743.html)
- [RFC 9484 Proxying IP in HTTP](https://www.rfc-editor.org/rfc/rfc9484)
- [RFC 4787 NAT behavioural requirements for UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [draft-ietf-v6ops-rfc7084bis](https://datatracker.ietf.org/doc/draft-ietf-v6ops-rfc7084bis/) and [RFC 7084](https://www.rfc-editor.org/info/rfc7084)
- [RFC 9462 DDR](https://rfc-editor.org/rfc/rfc9462.html)
- [RFC 8520 MUD](https://www.rfc-editor.org/rfc/rfc8520.html) and [IETF blog on MUD](https://www.ietf.org/blog/mud/)
- [RFC 9097 IP capacity](https://www.rfc-editor.org/rfc/rfc9097.html), [RFC 8762 STAMP](https://www.rfc-editor.org/rfc/rfc8762.html), [RFC 9411](https://www.rfc-editor.org/rfc/rfc9411.html)
- [TR-181 Issue 2 Amendment 14 (TR-471 objects)](https://mobileeurope.co.uk/wp-content/uploads/2020/11/www.broadband-forum.org_technical_download_TR-181_Issue-2_Amendment-14.pdf)
- [Linux DSA documentation](https://docs.kernel.org/networking/dsa/index.html), [switchdev](https://www.kernel.org/doc/html/v6.13/networking/switchdev.html), [nftables flowtable](https://docs.kernel.org/networking/nf_flowtable.html)
- [Linux MPTCP documentation](https://docs.kernel.org/networking/mptcp.html)
- [OpenConfig projects (gNMI/gNOI)](https://openconfig.net/projects/)
- [SAI / SONiC overview (Microsoft)](https://azure.microsoft.com/en-us/blog/sonic-the-network-innovation-powerhouse-behind-azure/)
- [IEEE 802.1 TSN summary slides, 2025](https://grouper.ieee.org/groups/802/1/files/public/docs2025/admin-tsn-summary-1125-v01.pdf)
- [IEEE 802.1Q](https://standards.ieee.org/ieee/802.1q/10323/), [802.1X](https://standards.ieee.org/ieee/8802-1X/10774/)
- [Wi-Fi QoS Management](https://www.wi-fi.org/node/37398)
- [CRA reporting obligations (European Commission)](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting)
- [EN 18031 harmonisation (SGS)](https://www.sgs.com/en-es/news/2025/02/safeguards-02625-eu-harmonizes-en-18031-standards), [Implementing Decision (EU) 2025/138](https://eur-lex.europa.eu/eli/dec_impl/2025/138/oj/eng)
- [FCC Cyber Trust Mark update (Cooley)](https://www.cooley.com/news/insight/2026/2026-11-10-fcc-advances-us-cyber-trust-mark-program)
