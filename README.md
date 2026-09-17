# APK:plugin:DANTE

Dante discovery — mDNS (Audinate service tags) and SAP, one container.

| | |
|---|---|
| **Recipe** | `Docker/docker-compose.yml` — no Dockerfile: it runs a binary from the shared plugin image built by `APK:plugins:Build` |
| **Source** | `APK:BareMetal/PLUGINS/PLUGIN:audio:DANTE` (bin `apk-dante`) (not copied here: the plugin image builds it where it is) |
| **Profile** | `discovery` |
| **Talks to** | the broker only |

Was a thread in `orchestrator/src/workers/discovery.rs`. Host networking: mDNS and SAP multicast do not cross a bridge. Moved into its own container by PLAN-3316.01.

---

*© 2026 — Written & Maintained by Anthony P. Kuzub. MIT Licence.*
