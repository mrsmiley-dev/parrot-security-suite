# FAQ

## Is this an antivirus?

No. It is a local security assessment and monitoring console. It does not replace antivirus/EDR.

## Does it scan remote systems?

The GUI focuses on the local system. Remote web scanning was removed from the GUI to keep the scope local.

## Does it change my system automatically?

No. Monitoring is read-only where possible. Firewall/hardening actions require explicit confirmation.

## Why does it ask for administrator permission?

Firewall status/changes and some system checks require elevated privileges. The GUI uses `pkexec` or `sudo`.

## Are passwords stored?

No. Passwords are analyzed locally and are not stored by the GUI or CLI.

## Can I use it on Ubuntu?

Yes. Debian/Ubuntu/Parrot are the primary targets. See the Install Guide.

## Can I script it?

Yes. Most CLI tools support JSON output.

## Does it guarantee my system is secure?

No. It helps identify and track issues. Security still requires review, patching, and good operational practices.
