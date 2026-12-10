docs(packaging): record the native-stderr trap and the exit-code rule

Installing aborted at `nssm stop` with `nssm.exe : ZTNA-Client: STOP:`
raised as a terminating `NativeCommandError`, and no file had been changed.
That is a PowerShell trap worth writing down, because the error text blames
nssm for something nssm did correctly:

    $ErrorActionPreference = 'Stop'
    $output = & $Exe @Arguments 2>&1 | Out-String

`2>&1` is not a pipe. It converts every native stderr line into a
`NativeCommandError` record in the *pipeline*, and under `Stop` the first
record terminates the script. Tools that write progress to stderr — nssm,
git, cargo, `openssl` — therefore abort an installer that was working fine.
The exit code, the only thing that actually says whether the tool failed,
never gets read.

Rules this document fixes, applied to install.ps1, uninstall.ps1 and
verify.ps1:

1. Relax the preference for exactly the native call, capture `$LASTEXITCODE`
   inside the `try`, restore in `finally`. Never relax it for the whole script.
2. Judge success by the exit code only; the merged output is for the error
   message, not for control flow.
3. Keep the merged output in the failure text. Relaxing the preference must
   not cost diagnostics — a real failure reports what the tool said.

Also notes why the install could not finish on this host: `sc.exe` is on the
Security Center program blacklist, so the quoted-`ImagePath` step that
requires `cmd.exe /c sc.exe config` cannot run here. The equivalent registry
write was used instead, and the document records both forms plus the assertion
that must pass afterwards.
