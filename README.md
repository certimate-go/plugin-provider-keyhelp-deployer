# KeyHelp deployment provider

With an API key, use KeyHelp 24.1 or later and grant the key permission to write certificates and the selected domains. The plugin updates the named certificate or creates it on the first deployment. Use one workflow node per server. [KeyHelp REST API](https://app.swaggerhub.com/apis-docs/keyhelp/api/2.15).

With a panel username and password, give the account permission to manage certificates and modify domain security settings. Enter the domain IDs from the domain edit URLs in the deployment node. This mode uses KeyHelp's password login forms and requires an account that can sign in without an interactive second factor. It adds a certificate fingerprint to the certificate name so a retry can reuse the same import. Earlier certificate versions remain in the panel after renewal. [KeyHelp account permissions](https://kb.keyhelp.de/print-164.html).

[Logo source](https://www.keyweb.de/assets/uploads/logos/keyhelp-signet-transparent.svg).
