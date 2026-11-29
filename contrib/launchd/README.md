# omaseal-lockwatch (macOS)

Drops agent + native sessions when the Mac locks, sleeps, or the screen
locks — the Apple-Keychain boundary on top of the session timer. Powered
by `omaseal-presence --watch` beside the omaseal binary.

## Install

```sh
mkdir -p ~/Library/LaunchAgents

# Replace USER in the plist path first, or copy with sed:
sed "s|/Users/USER|$HOME|" com.duketopceo.omaseal-lockwatch.plist \
    > ~/Library/LaunchAgents/com.duketopceo.omaseal-lockwatch.plist

launchctl bootstrap gui/$UID ~/Library/LaunchAgents/com.duketopceo.omaseal-lockwatch.plist
```

Requires `omaseal-presence` installed beside `omaseal` (or in the
OmaSealBar.app bundle) — the same helper the presence gate uses.
On a host without it, the agent exits nonzero; `launchctl list | grep
omaseal` shows the exit status.
