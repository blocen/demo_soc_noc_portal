# IT Self-Service Portal

Minimales Self-Service Portal für IT/Netzwerk-Operations.  
Stack: **FastAPI** (Backend) + **htmx** (Frontend, kein Framework, kein Build-Step)

---

## Setup

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```

Dann: http://localhost:8000

---

## Struktur

```
portal/
├── main.py          ← FastAPI: alle Endpunkte
├── requirements.txt
└── static/
    └── index.html   ← Frontend: HTML + htmx (kein npm, kein Build)
```

---

## Endpunkte

| Methode | Pfad                  | Beschreibung                    |
|---------|-----------------------|---------------------------------|
| POST    | /api/firewall/check   | Connectivity Check (Src→Dst:Port)|
| POST    | /api/firewall/object  | Objekt Lookup (IP / Hostname)   |
| POST    | /api/logs/query       | Log-Abfragen (VPN / AD / DNS)   |

---

## TODOs – echte Backends anschliessen

Jeder Endpunkt in `main.py` hat einen `# TODO`-Kommentar mit Beispiel-Code:

- **Firewall**: Palo Alto Panorama, Fortinet, CheckPoint API
- **IPAM/Objekte**: NetBox (`pynetbox`), Infoblox
- **Logs**: Splunk (`splunklib`), Elasticsearch (`elasticsearch-py`)

---

## Authentifizierung (empfohlen vor Prod)

SSO via Azure AD / Entra ID mit `fastapi-azure-auth` oder `python-jose`:

```python
from fastapi_azure_auth import SingleTenantAzureAuthorizationCodeBearer
azure_scheme = SingleTenantAzureAuthorizationCodeBearer(
    app_client_id=CLIENT_ID,
    tenant_id=TENANT_ID,
)
```

---

## Erweiterung – neuer Use Case

1. Neuen Endpunkt in `main.py` (mit Mock → später echtes Backend)
2. Neuen Tab in `index.html` (copy/paste eines bestehenden Tabs)
3. Neue `render*`-Funktion in JS
