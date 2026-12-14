# Detection notes: triage, false positives and tuning

Notes an L1/L2 analyst can use when one of these rules fires, plus what to tune before
enabling a rule in a new environment. The rules themselves are in `detections/`; MITRE
mapping is in [mitre-coverage.md](mitre-coverage.md).

## Password spray against Entra ID from a single IP
- **Triage first:** is `SuccessAfterSpray` true? If so, treat the successful accounts as
  compromised until proven otherwise and check their sign-ins after `FirstSeen`.
- **False positives:** a misconfigured service or a shared NAT egress (a university, a
  mobile carrier) where many users mistype passwords at once.
- **Tune:** `distinctAccountThreshold` for your tenant size; exclude known egress IPs with
  a watchlist rather than hard-coding them.
- **Limitation:** slow sprays from rotating IPs (one attempt per IP) do not reach the
  threshold. Pair with Entra ID Protection's password spray risk detection.

## MFA fatigue
- **Triage first:** contact the user by phone, not email or Teams. Did they approve a
  prompt they did not start? Check sign-ins from `SuccessIPs`.
- **False positives:** 500121 also covers timeouts and users ignoring prompts on a phone
  they left at home. A burst from the user's own usual IP and device is usually benign.
- **Tune:** `mfaFailureThreshold`; the strongest fix is number matching in Authenticator,
  which makes this attack much harder.

## Suspicious inbox rule
- **Triage first:** where does it forward to (internal or external)? Was it created from
  an IP the user normally uses? Combine with the user's recent sign-ins.
- **False positives:** users forwarding to a personal mailbox (a policy issue, still worth
  a ticket), assistants managing an executive's mail, legitimate "delete newsletters" rules.
- **Tune:** extend `financeKeywords` with the language of your business. Note that
  `DeleteMessage` is matched by parameter name, so a rule that sets it to `False` still
  scores; check `RuleParameters`.

## Encoded PowerShell
- **Triage first:** read `DecodedCommand`. Download cradle, AMSI bypass or reflection
  means contain the host; plain admin scripts usually do not.
- **False positives:** management tools (SCCM/ConfigMgr, some RMM agents, Intune scripts)
  that ship encoded commands.
- **Tune:** add their parent processes to `allowedParents`. Prefer allowlisting by parent
  process and signer over by command line, which attackers can copy.

## LSASS memory dump
- **Triage first:** isolate the host (with approval), then look for the dump file and for
  lateral movement from that host with the account that ran the command.
- **False positives:** a support engineer running ProcDump during a supervised
  troubleshooting session. That should have a change ticket.
- **Limitation:** catches command-line techniques only. Tools that open LSASS through the
  API without a revealing command line need Defender's own LSASS protection alerts or
  `DeviceEvents` OpenProcess telemetry.

## Scheduled task persistence
- **Triage first:** what does `TaskAction` run, and does that file exist and have a known
  signer? An Office parent creating a task is almost always malicious.
- **False positives:** installers and updaters that live in `ProgramData` or `AppData`
  (Teams, Zoom, browser updaters) and are started by `cmd.exe`.
- **Tune:** the score threshold of 2 keeps single-signal noise out; allowlist known
  updaters by `TaskName` if they still alert.

## AWS root account usage
- **Triage first:** who has the root credentials, and was this planned (billing, account
  closure, support plan change)? `ConsoleLoginWithoutMfa` is High on its own.
- **False positives:** the few tasks that require root. Ask for the change ticket.
- **Tune:** nothing to tune; reduce the noise by not using root.
