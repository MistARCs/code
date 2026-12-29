
Teil 1: Transformer-Plugins (Formatierer & Tarnkappen)

Schnittstelle: encode(bytes) -> bytes / decode(bytes) -> bytes (beliebig verschachtelbar)

A. Bild- & Grafik-Transformer

• PNG/WebP LSB-Stego: Versteckt Chunks unsichtbar in den niedrigstwertigen Bits (Least Significant Bits) eines echten Trägerfotos.
• Image-Append / EXIF-Injector: Hängt verschlüsselte Bytes ans Dateiende (EOF) eines JPEGs/PNGs oder schreibt sie in benutzerdefinierte XMP/EXIF-Metadaten-Blöcke (für Plattformen ohne Re-Komprimierung).
• Raw-Bitmap / Pixel-Grid: Wandelt Bytes direkt in unkomprimierte RGB-Pixel eines PNGs um (extrem hohe Datendichte).
• SVG-Path-Encoder: Kodiert Binärdaten als Vektor-Koordinaten oder unsichtbare <metadata>-Tags in einer gültigen SVG-Vektorgrafik.

B. Audio-Transformer

• Lossless PCM-WAV / FLAC: Schreibt Chunk-Bytes direkt als 16-/24-Bit-Audio-Samples in eine gültige WAV- oder FLAC-Datei (klingt wie weißes Rauschen, 100 % verlustfrei).
• Acoustic-Modem (FSK / OFDM): Moduliert Chunks als hörbare Tonfolgen in eine WAV/MP3-Datei (überlebt verlustbehaftete MP3/AAC-Komprimierung auf Streaming-Plattformen).
• ID3 / Audio-Metadata-Tag: Versteckt kleine Chunks in den Cover-Art- oder Kommentar-Frames einer MP3-/OGG-Datei.

C. Video-Transformer

• B/W Macroblock-Video (MP4/MKV): Rendert Chunks als grobe Schwarz-Weiß-Blöcke (z. B. 8×8 oder 16×16 Pixel) inkl. Synchronisations-Ecken und innerer Fehlerkorrektur (überlebt H.264/VP9/AV1-Re-Encoding).
• Video-Container-Atom: Bettet Chunks als benutzerdefinierte uuid- oder free-Boxen direkt in die Struktur einer MP4/MOV-Datei ein.

D. Text-, Dokument- & Struktur-Transformer

• MIME-Email-Builder (.eml): Verpackt Chunks als Base64-Anhang oder Inline-Part in eine RFC-konforme E-Mail mit deterministischer Message-ID und Subject.
• CalDAV-Event (.ics): Tarnt Chunks als Kalendereintrag (im ATTACH- oder DESCRIPTION-Feld) mit deterministischer UID.
• CardDAV-vCard (.vcf): Bettet Chunks als PHOTO- oder NOTE-Block in eine digitale Visitenkarte ein.
• PDF-Container: Erzeugt ein valides PDF-Dokument und hängt den Chunk als unsichtbaren eingebetteten File-Stream (/EmbeddedFile) an.
• Zero-Width-Unicode-Stego: Kodiert kleine Chunks in unsichtbare Unicode-Steuerzeichen (U+200B, U+200C etc.), die in normalen Text-Posts oder Kommentaren versteckt werden.
• Base64 / Hex / ASCII85-Wrapper: Wandelt Binärdaten in reinen druckbaren Text für Pastebins, JSON-APIs oder SQL-Datenbanken um.

Teil 2: Connector- / Transport-Plugins (Speicher-Backends)

Schnittstelle: put(id, bytes) / get(id) / exists(id) / delete(id)

A. Object Storage & Klassische Cloud-Drives

• Universal S3: Deckt AWS S3, Cloudflare R2, Backblaze B2, Wasabi, MinIO, Hetzner, IONOS, Exoscale, IDrive e2, Scaleway, Storj und Oracle Cloud ab.
• Universal WebDAV: Deckt Nextcloud, ownCloud, Koofr, Infomaniak kDrive, Box, Hetzner Storage Box und GMX/WEB.DE MediaCenter ab.
• Google Drive API: Nutzt den versteckten appDataFolder oder reguläre Drive-Ordner.
• Microsoft Graph (OneDrive): Spricht OneDrive Personal und SharePoint/Business an.
• Dropbox API: Direkter Chunk-Upload per Content-Hash-Verifizierung.
• pCloud API: Schneller binärer Upload (EU- oder US-Cluster).
• MEGA (SDK / S4): Clientseitig verschlüsselter Cloud-Speicher.
• Yandex Disk / Mail.ru Cloud: Russische Cloud-APIs mit hohem kostenlosem Speicher.

B. E-Mail- & Groupware-Protokolle

• Universal IMAP (APPEND / UID SEARCH): Nutzt jedes IMAP-Postfach (Gmail, Yahoo, GMX, WEB.DE, Infomaniak, Zoho, Yandex, Mail.com, iCloud) als Objektspeicher ohne E-Mail-Versand.
• Universal CalDAV / CardDAV: Schreibt und sucht Chunks über HTTP-PUT und REPORT-Queries auf Kalender-/Kontaktservern.

C. Entwickler-, Code- & Datenbank-Plattformen

• Git-Provider-API (GitHub, GitLab, Codeberg, Bitbucket, Gitee): Speichert Chunks als Blobs/Dateien in privaten Repositories oder Gists/Snippets.
• Serverless KV & SQL (Cloudflare KV/D1, Upstash Redis, Supabase, Firebase, MongoDB Atlas): Extrem schnelle REST-Storage-Endpunkte für kleine Chunks oder Index-Fragmente.
• Docker / OCI Container Registry (Docker Hub, GHCR): Verpackt Chunks als Layer in privaten Container-Images.

D. Messenger & Chat-Netzwerke

• Telegram (MTProto): Nutzt „Saved Messages“ oder private Kanäle (bis 2 GB pro Chunk, unbegrenzt).
• Matrix (Client-Server API): Legt Chunks als Nachrichten oder Media-Uploads in privaten Räumen ab.
• Discord (Webhooks / Bot-API): Nutzt private Server-Kanäle als Datei-Ablage.
• Slack / Mattermost: Nutzt private Workspaces/Channels als Datei-Backend.

E. Video-, Audio-, Bild- & Dokumenten-Plattformen

• YouTube Data API: Lädt Video-kodierte Chunks als „ungelistete“ Videos hoch (kombiniert mit B/W Macroblock-Video).
• PeerTube / Vimeo / Dailymotion / Odysee: Alternative Video-Hoster für Video-Chunks.
• SoundCloud / Internet Archive (archive.org) / Bandcamp: Speichert WAV/FLAC- oder FSK-kodierte Chunks (kombiniert mit Audio-Transformern).
• Flickr / Imgur / ImgBB / catbox.moe: Speichert Bild-getarnte Chunks (kombiniert mit Bild-Transformern).
• Scribd / Issuu / SlideShare: Speichert PDF-getarnte Chunks (kombiniert mit PDF-Container).

F. Dezentrale, Netzwerk- & Selbstgehostete Backends

• SFTP / SCP / FTPS: Spricht jeden beliebigen VPS, NAS (Synology/QNAP) oder Router-USB-Speicher an.
• SMB / NFS: Lokales Netzwerk-Storage (für hybrides Lokal/Cloud-RAID).
• IPFS (Pinning-APIs wie Pinata, Filebase, Storacha): Inhaltsadressierter Speicher im dezentralen IPFS-Netz.
• Pastebins & Temp-Hoster (PrivateBin, Rentry, 0x0.st): Für kurzlebige Chunks oder Dead-Drop-Synchronisation.
