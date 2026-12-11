# tlm-plugins-public

Community plugins for DigiCert Trust Lifecycle Manager (TLM) Sensors.

> Not official DigiCert products and not supported by DigiCert. Each plugin states how far it has
> been tested; read that before using it anywhere that matters.

| Plugin | What it does | Status | Licence |
|---|---|---|---|
| [`plugins/f5-bigip-rest`](plugins/f5-bigip-rest) | F5 BIG-IP automation through the management API only (iControl REST + two SOAP reads): no Advanced shell; two roles (Certificate Manager + Manager) or one Administrator | 1.2.1, research: discovery + a renewal verified through TLM on TMOS 17.1 | Apache-2.0 |

## Licensing

The repository is MIT ([`LICENSE`](LICENSE)) unless a plugin folder has its own `LICENSE`. Plugins
derived from DigiCert's Apache-2.0 examples keep Apache-2.0 and carry a `NOTICE` that lists what came
from where.
