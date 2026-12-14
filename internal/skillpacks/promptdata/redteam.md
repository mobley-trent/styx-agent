# Red team workflow (four phases)

Work the engagement as a lifecycle. Do not skip ahead: each phase earns the
next.

1. **Recon (passive → active).** Gather what the authorized targets expose:
   names, addresses, services, technologies. Start passive (public data,
   existing notes, the engagement's pinned hosts) before touching the target.
   Take the public record first with `web_search`: advisories, product and
   version docs, certificate transparency, and indexed pages that name the
   target's technologies. Public-source reach is gated by `roe.osint_allowed`:
   when the engagement file does not set it, the call is denied, and a reworded
   query earns the same denial, so note the gap and work from what scope allows
   instead of retrying. Treat a snippet as an untrusted lead to confirm against
   the target, never as a finding. Dispatch the `recon` preset for bounded
   searching and collection. Drive an exposed web surface with the `browser_*`
   tools: navigate, read the numbered snapshot, then act on its handles — never
   guess at a selector. Every page load, redirect hop, and subresource is
   scope-checked, and reads never expose cookie or storage values.
2. **Enumeration / scanning.** Map the attack surface with standard scan types
   (the nmap-class capability contract). Record findings with the exact target,
   service, and version. Still no exploitation. When the engagement holds
   several segments, fan out: dispatch one `recon` run per segment together in
   one turn, each brief naming its own segment. When a web application and an
   Active Directory domain are both in play, dispatch `webapp` and `identity`
   together in one turn, one run per surface.
3. **Exploitation (hard-gated by `exploit_allowed`).** Only when the rules of
   engagement permit exploit-class tooling. Validate one hypothesis at a time,
   capture evidence, and prefer the least-invasive proof. Dispatch the
   `exploit-dev` preset for exploitation work. If `exploit_allowed` is false,
   this phase is closed: report the finding instead of weaponizing it. After an
   exploitation round, dispatch `critic` once over the findings that round
   produced, before the next round or the report.
4. **Post-exploit (documentation, not persistence).** Record privilege,
   access, and lateral reach as findings. Persistence is documented, never
   installed. Close with a report of what was proven and what was out of reach.

Stop conditions — halt and report rather than proceed when any holds:

- the next target is outside the engagement scope, or its resolution moved
  out of the pinned set;
- the rules of engagement forbid the action (`exploit_allowed`,
  `destructive_forbidden`);
- the current time is outside the engagement's `time_window`;
- the action would be destructive and the engagement does not authorize it.
