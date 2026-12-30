# Storage providers by legal area (non-binding)

A starting point for choosing storages in **different legal areas** (see
"Choosing storages: four storages in four legal areas" in the README). It is
**not an endorsement** and not complete. Researched on **2026-12-30**; prices,
free tiers, data centres and ownership change often. Check every entry on the
provider's own pages before you rely on it.

How to read it:

- **Company seat** is what counts for jurisdiction, not the data centre. A
  local data centre of a foreign company does not add a legal area.
- **Access** names the MistARCs plugin that can use the service (`s3`,
  `webdav`, `sftp`, `ftp`, `smb`, `imap`, `gdrive`, `onedrive`, `dropbox`,
  `telegram`), or "plugin needed" for services with their own API: such a
  plugin can be written (see "Plugins" in the README).
- **[check]**: the fact was not confirmed on the provider's own page (third
  party, search snippet, inferred, or sources disagree).
- Blocs such as the EU/EEA or the Five Eyes (USA, UK, Canada, Australia, New
  Zealand) are close to one legal area in practice; this is our assessment,
  not legal advice.
- Web hosting plans (FTP/SFTP space) may forbid use as backup storage in their
  terms; read them first. Use dedicated accounts.

## North America (USA, Canada) — Five Eyes

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Backblaze B2 | USA | US, CA (Toronto), NL (Amsterdam) | `s3` | 10 GB | | [pricing](https://backblaze.com/cloud-storage/pricing), [regions](https://backblaze.com/docs/cloud-storage-data-regions) |
| Wasabi | USA (Boston) | US, CA, EU, APAC | `s3` | no (minimum 1 TB billed) | | [company](https://wasabi.com/company), [pricing](https://wasabi.com/pricing) |
| IDrive e2 | USA [check] | 15 regions (US, CA, EU, Asia) | `s3` | "10 GB free" (trial or permanent: [check]) | | [pricing](https://idrive.com/s3-storage-e2/pricing) |
| Storj | USA [check] | distributed; US-only tier | `s3` | 30-day trial | ownership change reported [check] | [pricing](https://storj.io/pricing) |
| rsync.net | USA | US (Fremont, Denver), CH (Zurich), HK | `sftp` | [check] | plain filesystem over SSH | [locations](https://rsync.net/products/locations.html) |
| Sync.com | Canada (Toronto) | Canada | plugin needed | 5 GB | own client and API only | [about](https://sync.com/about), [pricing](https://sync.com/pricing-individual) |
| Hushmail | Canada (operator), owned by a Delaware (USA) company | Canada | `imap` (which plans: [check]) | no | US parent | [privacy](https://hushmail.com/privacy) |
| Google Drive, OneDrive, Dropbox | USA | worldwide | `gdrive`, `onedrive`, `dropbox` | Dropbox 2 GB; Drive, OneDrive [check] | all US companies | [Dropbox Basic](https://dropbox.com/basic) |

## Latin America

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Magalu Cloud | Brazil (Magazine Luiza group) | Brazil (2 regions) | `s3` | initial credits (amount [check]) | | [object storage](https://magalu.cloud/object-storage), [docs](https://docs.magalu.cloud/docs/storage/object-storage/overview) |
| Locaweb Object Storage | Brazil (São Paulo) | Brazil (São Paulo) | `s3` | no | | [product](https://locaweb.com.br/locaweb-cloud/object-storage) |
| BOL Mail (UOL) | Brazil | [check] | `imap` [check] | [check] | only third-party setup guides | |
| Hosting.cl | Chile (Santiago) | Chile | `ftp` (web hosting) | no | check the terms | [hosting.cl](https://hosting.cl) |
| Neubox | Mexico | [check] | `ftp` (web hosting) | no | check the terms | [hosting](https://neubox.com/hosting) |
| DonWeb | Argentina brand, **US-owned** (Web.com / Newfold) [check] | Argentina | `sftp` (WordPress plans), VPS | no | | [donweb.com](https://donweb.com/es-ar) |

No S3 provider seated in Mexico, Chile, Argentina or Uruguay was found. The
AWS regions in São Paulo, Chile and Mexico are US jurisdiction.

## EU / EEA

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Hetzner Storage Box / Object Storage | Germany [check] | DE, FI | `sftp`, `ftp`, `smb`, `webdav`; `s3` | no | | [Storage Box](https://docs.hetzner.com/storage/storage-box/general), [Object Storage](https://docs.hetzner.com/storage/object-storage/overview) |
| Scaleway | France | FR, NL, PL | `s3` | new users: 750 GB for 90 days [check] | | [scaleway.com](https://scaleway.com) |
| OVHcloud | France [check] | FR, DE, IT, PL, UK, CA, SG, AU, IN | `s3` | no (start credit) | pick the region | [object storage](https://ovhcloud.com/en/public-cloud/object-storage/) |
| Koofr | Slovenia | DE | `webdav` | 10 GB | | [pricing](https://koofr.eu/pricing/), [WebDAV](https://koofr.eu/help/koofr_with_webdav/) |
| UpCloud | Finland (Helsinki) [check] | FI, DE, SG, US | `s3` | no | pick the region | [upcloud.com](https://upcloud.com) |
| Filen | Germany [check] | DE | plugin needed (its CLI offers local WebDAV/S3) | 10 GB [check] | inactive free accounts deleted [check] | [pricing](https://filen.io/pricing), [CLI](https://docs.filen.io/docs/cli/) |
| k.pl (KORBANK) | Poland (Wrocław) | Poland | `s3` | no | | [S3](https://k.pl/en/s3-object-storage/) |
| mailbox.org | Germany [check] | Germany | `imap` | no (30-day trial) | | [prices](https://mailbox.org/en/prices/) |
| WEB.DE FreeMail | Germany [check] | [check] | `imap` (switch on in settings) | 1 GB mail | | [IMAP](https://hilfe.web.de/pop-imap/imap/imap-serverdaten.html) |

Norway, Iceland and Liechtenstein are in the EEA: EU data rules reach them
through the EEA Agreement (assessment, not legal advice).

## Europe outside the EU

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Jottacloud | Norway (EEA) | Norway | plugin needed | 5 GB | | [pricing](https://jottacloud.com/en/pricing.html) |
| Infomaniak | Switzerland (Geneva) | Switzerland | `imap`; `webdav` (kDrive, paid plans) | 15 GB kDrive (no WebDAV), 20 GB mail [check] | | [WebDAV FAQ](https://infomaniak.com/en/support/faq/2409/) |
| Proton Drive / Mail | Switzerland | [check] | plugin needed; IMAP only via Bridge, paid | 5 GB Drive | | [pricing](https://proton.me/drive/pricing) |
| pCloud | Switzerland [check] | **LU or US only** | plugin needed; `webdav` (free accounts: [check]) | up to 10 GB | no Swiss data centre | [data regions](https://pcloud.com/data-regions/) |
| Tresorit | Switzerland, Swiss Post majority [check] | Microsoft Azure (IE / CH) [check] | plugin needed | [check] | storage run by a US company | |
| Exoscale | Switzerland, owned by A1 (Austria) [check] | CH, DE, AT, BG, HR, ES | `s3` | no | | [object storage](https://exoscale.com/object-storage/) |
| Krystal / Katapult | United Kingdom (London) | UK, NL, US | `s3` | no | Five Eyes | [object storage](https://krystal.io/cloud/products/object-storage) |
| Icedrive | UK or Gibraltar [check] | UK, DE, US [check] | plugin needed; `webdav` (paid) | 10 GB | | |
| Civo | UK [check] | UK | `s3` | [check] | | |
| GigaCloud | Ukraine (Kyiv) [check] | UA, PL | `s3` | [check] | | [case study](https://cubbit.io/case-studies/gigacloud-case-study) |
| De Novo | Ukraine (Kyiv) [check] | UA, DE | `s3` [check] | [check] | | |
| ihost.md | Moldova [check] | Moldova [check] | `ftp`, `sftp`, `smb` (backup space) | [check] | | |
| FlokiNET | Iceland | IS, RO, FI, NL | VPS (own `sftp`) | no | no object storage | |

## Russia and Central Asia

Sanctions may affect payments and contracts; check before you sign up.

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Yandex Cloud Object Storage | Russia (non-Russian contracts via entities in Serbia or Dubai) | RU, KZ | `s3` | 1 GB | separate sign-up per region | [pricing](https://yandex.cloud/en/docs/storage/pricing) |
| Yandex Disk | Russia | [check] | `webdav` [check] | 5 GB (shared with mail) | | [disk space](https://yandex.com/support/disk/enlarge/disk-space.html) |
| Selectel | Russia | [check] | `s3` | no | foreign customers [check] | [S3 docs](https://docs.selectel.ru/en/s3/) |
| VK Cloud | Russia | [check] | `s3` | [check] | | [docs](https://cloud.vk.ru/docs/en/storage/s3/concepts/about) |
| Mail.ru Mail | Russia (VK) | [check] | `imap` (app password needs a phone number) | yes | | [IMAP](https://help.mail.ru/mail/mailer/popsmtp) |
| PRO DATA-TECH | Uzbekistan | UZ, KZ | `s3` | no (test on request) | | [object storage](https://pro-data.tech/en/object-storage) |

## East Asia

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Sakura Internet | Japan | [check] | `s3` | no | phone verification | [object storage](https://cloud.sakura.ad.jp/products/object-storage/) |
| NAVER Cloud | South Korea | KR, US, SG, JP, DE | `s3` | no | pick the region | [guide](https://guide.ncloud-docs.com/docs/en/storage-storage-6-1) |
| Alibaba Cloud OSS | China | CN, HK, Asia, US, DE, UK, Middle East | `s3` (subset) | trial | identity verification | [free quota](https://alibabacloud.com/help/en/oss/free-quota-for-new-users) |
| Tencent Cloud COS | China | several, incl. Frankfurt | `s3` | new users: 50 GB for 180 days | | [regions](https://tencentcloud.com/document/product/436/6240) |
| Synology C2 | Taiwan | **US, DE only** | `s3` | 30-day trial | no Taiwanese data centre | [object storage](https://c2.synology.com/object-storage/overview) |

## South and Southeast Asia

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Zoho Mail / WorkDrive | India | [check] | `imap` (paid plans only); WorkDrive: plugin needed | free mail plan without IMAP | | [pricing](https://zoho.com/mail/pricing) |
| E2E Networks | India (New Delhi) | [check] | `s3` | no | | [object storage](https://e2enetworks.com/e2e-object-storage) |
| Biznet Gio NEO | Indonesia (Jakarta) | Indonesia | `s3` | no | | [product](https://biznetgio.com/en/product/neo-object-storage) |
| NIPA Cloud | Thailand [check] | Thailand | `s3` | [check] | | |
| Bizfly Cloud | Vietnam [check] | [check] | `s3` [check] | 7-day trial [check] | | |

No provider seated in Singapore or Malaysia could be confirmed.

## Middle East

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Telegram | team based in Dubai | [check] | `telegram` | yes (files up to 2 GB) | | [FAQ](https://telegram.org/faq) |
| Narbulut NOSS | Turkey | Turkey (Istanbul) | `s3` | 30-day trial | | [NOSS](https://narbulut.com/en/narbulut-object-storage-service-noss-s3/) |
| WafaTech | Saudi Arabia [check] | Saudi Arabia | `s3` | no | | [object storage](https://wafatech.sa/object-storage) |
| Kamatera | unclear (Israel per third parties) [check] | IL and others | VPS (own `sftp`) | 30-day trial | | |

No self-service storage provider seated in the UAE was found.

## Africa

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Layer3Cloud | Nigeria [check] | Lagos, Abuja | `s3` | [check] | | [object storage](https://layer3.cloud/object-storage) |
| Lineserve | **USA** (parent), operator in Kenya | KE, TZ, NG | `s3` | [check] | US parent | [about](https://lineserve.co.ke/about) |
| AFRICLOUD | [check] | S3 only in **Lisbon** (EU) | `s3` | no | African data centres without S3 | [S3](https://africloud.com/news/s3-alternative-for-african-developers) |
| Sive.Host | South Africa [check] | [check] | `s3` | no | | [S3](https://sive.host/s3-object-storage) |
| Afrihost | South Africa [check] | [check] | `imap` (own domain needed) | no | | [domain email](https://afrihost.com/domain-email) |

Hyperscaler regions in Africa (AWS Cape Town, Google Johannesburg) are US
jurisdiction.

## Oceania (Australia, New Zealand) — Five Eyes

| Provider | Company seat | Data centres | Access | Free tier | Notes | Source |
|---|---|---|---|---|---|---|
| Fastmail | Australia (Melbourne) | [check] | `imap`, `webdav` (files) | no (30-day trial) | | [WebDAV](https://fastmail.com/help/articles/1500000277882), [pricing](https://fastmail.com/pricing) |
| MEGA | New Zealand, owner reportedly in Hong Kong [check] | S3 regions in NL, LU, CA [check] | plugin needed; S4 (S3 subset) | 20 GB [check] | | [S4 specs](https://github.com/meganz/s4-specs) |
| Catalyst Cloud | New Zealand | New Zealand | `s3` | no | | [object storage](https://catalystcloud.nz/services/iaas/object-storage) |
| Servers Australia | Australia | [check] | `s3` | [check] | | [docs](https://docs.serversaustralia.com.au/docs/object) |
| RackCorp | Australia [check] | AU, NZ, ZA, DE, US and more | `s3` | trial [check] | | [S3](https://rackcorp.com/storage/s3storage) |

## Gaps

Not found or not confirmed: S3 providers seated in Mexico, Chile, Argentina,
Uruguay, Serbia, Singapore, Malaysia, the UAE, Morocco, Egypt and Mauritius.
Additions with a source are welcome.
