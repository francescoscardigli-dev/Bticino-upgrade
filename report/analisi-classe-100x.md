# BTicino Classe 100X16E: rete, progetti, sicurezza e idee

*Analisi in sola lettura del 4 dicembre 2026. Nessuna impostazione, firmware o
password del citofono è stata toccata; nessuna credenziale o exploit provato.*

## In breve

- **La scansione di rete non è ancora stata fatta.** Questa sessione gira in un
  container cloud che non vede la tua rete di casa, e nessun tuo computer è
  collegato. Ho preparato due script di sola lettura (cartella
  [`strumenti/`](../strumenti/LEGGIMI.md)) che fanno il passo 1 dal tuo PC senza
  installare nulla (nmap non serve).
- **La prima cosa da capire è la generazione del tuo 100X**, perché decide
  tutto il resto:
  - **firmware 1.x**, app **Door Entry CLASSE100X**, cloud Legrand: unità
    prodotte prima di giugno 2023;
  - **firmware 2.x**, app **Home + Security**, cloud Netatmo: unità successive.

  I due firmware non sono compatibili tra loro e Legrand, per ora, non prevede
  una migrazione.
- **Senza toccare il citofono** puoi già portarlo in Home Assistant via cloud:
  apertura porta, luce scale e, a seconda del progetto, campanello con foto e
  video dal vivo.
- **Modificare il firmware** (solo 1.x) dà controllo locale, RTSP e MQTT, ma
  comporta il rischio di bloccare il dispositivo, la perdita della garanzia e,
  di norma, la fine degli aggiornamenti ufficiali. È un passo da decidere a parte.
- **Sicurezza:** non risultano CVE pubbliche per Classe 100X/300X. Secondo la
  documentazione dei progetti community, il firmware 1.x di serie espone poco
  alla LAN. I punti deboli più probabili sono l'account cloud e le modifiche
  fatte in casa.

---

## 1. Rete

### 1.1 Cosa è stato possibile fare da qui

| Voce | Risultato |
|---|---|
| Rete vista da questa sessione | `192.0.2.0/24`, gateway `192.0.2.1`: è la rete di test del container cloud, non la tua |
| Computer tuo collegato | nessuno |
| IP del PC, subnet, gateway di casa | **da rilevare** con lo script |
| IP e MAC del citofono | **da rilevare** con lo script |
| Porte e servizi del citofono | **da rilevare** con lo script |

Due modi per completare il passo 1:

1. **Esegui lo script sul PC** e incollami `report.txt` (istruzioni in
   [`strumenti/LEGGIMI.md`](../strumenti/LEGGIMI.md)). Sequenza: `--discover-only`,
   poi `--quick` sull'IP trovato, poi la scansione completa (2-4 minuti).
2. **Continua il lavoro in una sessione di Claude Code che gira sul tuo PC**:
   l'app desktop di Claude, oppure `claude remote-control` in un terminale
   aperto nella cartella del progetto (la sessione compare poi nell'app Claude
   Code). Lì i comandi girano sul PC e ognuno lo approvi tu.

### 1.2 Come si riconosce il citofono

- **MAC:** prefisso `00:03:50` (BTicino S.p.A.). È il prefisso che compare negli
  identificativi dei moduli Classe 100X/300X, sia nel cloud Netatmo
  (`bticino_intercom`) sia nel nome host dei 100X 1.x.
  Gli script cercano anche Netatmo (`70:EE:50`) e i blocchi Legrand
  (`00:04:74`, `00:26:EC`, `90:02:8A`, `C0:5F:87` e due blocchi più piccoli).
- **Nome host:** sui 100X 1.x documentati è del tipo `C1X-00-03-50-xx-xx-xx`.
- **Dal citofono stesso:** il menu delle impostazioni Wi-Fi mostra l'indirizzo
  IP; lo trovi anche nell'elenco DHCP del router.

### 1.3 Cosa aspettarsi (da verificare con la tua scansione)

Valori misurati dai progetti community su un **100X16E (344682), firmware 1.5.8**.
Il firewall interno del citofono ha politica `INPUT DROP` e le regole vengono
ricostruite a ogni riavvio
([jorgeavlobo, PROTOCOL.md §2](https://github.com/jorgeavlobo/bticino-classe100x-ha/blob/HEAD/docs/PROTOCOL.md);
[daniel-sc, PROTOCOL.md](https://github.com/daniel-sc/bticino-c100x-firmware-tools/blob/HEAD/docs/PROTOCOL.md);
[quietloft, note OpenWebNet](https://github.com/quietloft/bticino-c100x-door-control/blob/HEAD/docs/openwebnet-notes.md);
[DottoreTozzi, protocollo 100X](https://github.com/DottoreTozzi/ha-bticino-c100x/blob/HEAD/docs/classe-100x-protocol.md)).

| Porta TCP | Servizio | Atteso su 1.x di serie, dalla LAN |
|---|---|---|
| 5061 | SIP su TLS (flexisip): segnalazione delle chiamate, con certificato client | **aperta** (legata all'IP del citofono) |
| 50003 | JSON-RPC su TLS-PSK, usato dall'app per la messa in servizio | ammessa dal firewall; usata durante la messa in servizio, forse non in ascolto negli altri momenti |
| 53, 5678 | DNS / ruolo non documentato | ammesse dal firewall; non è detto che ci sia un servizio |
| 22 | SSH (dropbear 2017.75) | ammessa dal firewall, ma di serie il servizio non parte: **chiusa** |
| 20000, 20005, 40000, 40005 | OpenWebNet (in chiaro, XML, TLS) | **filtrate**: accettate solo sul collegamento USB |
| 21 | FTP per aggiornamenti e configurazione | avviato solo su richiesta, durante queste operazioni |
| 30006, 30007, 30013, 31006, 31007, 31013, 20001, 60000 | servizi interni; la 30006 comanda l'apriporta, senza autenticazione | solo `127.0.0.1`: **mai** visibili dalla LAN |
| RTSP (554, 8554, 6554) | streaming video | **assente**: sul 100X di serie il video passa solo nelle chiamate SIP/SRTP |

Per il **firmware 2.x (Netatmo)** non ho trovato misure pubbliche delle porte:
le scopriremo con la scansione. Il video lì passa via WebRTC, con segnalazione
tramite il cloud Netatmo
([bticino_intercom, "How it works"](https://github.com/k-the-hidden-hero/bticino_intercom#how-it-works)).

Gli script annotano da soli gli scostamenti da questo quadro: SSH aperto,
OpenWebNet raggiungibile, porte interne visibili, porte tipiche dei firmware
modificati (8080, 6554, 1984, 8091).

## 2. Prima di tutto: quale generazione hai?

| Indizio | Generazione 1 | Generazione 2 |
|---|---|---|
| App che usi | **Door Entry CLASSE100X** (BTicino) | **Home + Security** (Netatmo) |
| Versione firmware | 1.x (es. 1.5.8) | 2.x |
| Cloud | Legrand (Eliot, `*.bs.iotleg.com`) | Netatmo |
| Data di produzione | prima di giugno 2023 | da giugno 2023 |
| Firmware modificabile | sì, con i progetti community | no, nessun metodo pubblico |

Dove guardare:

- **Sul citofono o nell'app:** secondo la guida Legrand, se l'interfaccia
  mostra 1.x si usa Door Entry, se mostra 2.x Home + Security. Nell'app Door
  Entry la versione è nel menu ☰ → Impostazioni, alla voce dell'aggiornamento
  firmware ("Firmware Update").
- **Etichetta:** il codice data indica settimana e anno di produzione (es.
  `20W26` = settimana 26 del 2020). Il codice `344682` e la dicitura
  "with Netatmo" compaiono anche sulle unità di prima generazione, quindi da
  soli non bastano: l'unità del 2020 documentata da
  [jorgeavlobo](https://github.com/jorgeavlobo/bticino-classe100x-ha/blob/HEAD/docs/PROTOCOL.md)
  li riporta e ha il firmware 1.5.8.

Un community manager Legrand ha scritto che i 100X prodotti dopo giugno 2023
usano il cloud Netatmo con l'app Home + Security, e che per ora non è prevista
una migrazione dei vecchi C100X. Sul forum Netatmo un utente con firmware 1.5.7
riferisce che l'app non esegue l'aggiornamento a 2.x. Il README di
`bticino_intercom` parla invece di una migrazione annunciata da BTicino: se ti
interessa, chiedi conferma all'assistenza
([forum Legrand](https://developer.legrand.com/forums/topic/homesecurity-and-class-100x16e/);
[forum Netatmo](https://helpcenter.netatmo.com/hc/nl/community/posts/22795199140498-Upgrading-BTicino-Classe-100x-firmware-to-2-x);
[guida Legrand Classe100X_README_v1](https://assets.legrand.com/pim/AUTRE/Classe100X_README_v1.pdf);
[notizia BTicino](https://www.bticino.com/news/new-classe-100x-with-netatmo)).
Queste quattro pagine non erano raggiungibili da questa sessione: le
informazioni vengono dagli estratti del motore di ricerca.

## 3. Progetti esistenti

Stato al 4/12/2026, rilevato con l'API di ricerca di GitHub (data dell'ultimo
push e stelle). Una panoramica comparativa utile è
[bticinoresearch/projects](https://github.com/bticinoresearch/projects).

### 3.1 Senza modificare il citofono (via cloud)

| Progetto | Cosa fa | 100X / app | Manutenzione | Rischi |
|---|---|---|---|---|
| [k-the-hidden-hero/bticino_intercom](https://github.com/k-the-hidden-hero/bticino_intercom) (HACS predefinito), con [pybticino](https://github.com/k-the-hidden-hero/pybticino) e [bticino_ha_extras](https://github.com/k-the-hidden-hero/bticino_ha_extras) | Home Assistant: evento campanello, foto della chiamata e storico, serratura, luce scale, video WebRTC dal vivo, audio bidirezionale (HA ≥ 2026.11), blueprint pronti | **sì, solo Home + Security (2.x)** | **attivo**: ultimo push 23/11/2026, 102★, MIT; richiede HA ≥ 2026.5 | dipende da API cloud non ufficiali; password dell'account salvata in HA (meglio un account dedicato invitato alla casa); video solo su Chrome, Edge e Android, non su Safari/iOS/Firefox (limite del firmware del citofono) |
| [adaofeliz/bticino-door-entry-v1](https://github.com/adaofeliz/bticino-door-entry-v1) | Home Assistant: apertura serrature, luce scale, diagnostica; niente video, audio né notifiche di chiamata | **sì, solo Door Entry (1.x)** | **fermo**: attività solo il 5-6 giugno 2026, 2★, MIT | si appoggia all'API developer di Legrand (`api.developer.legrand.com`): secondo un estratto del forum Legrand, l'API è deprecata per il comando della serratura del 100X; richiede `curl` sull'host di HA; nessun aggiornamento da 6 mesi |
| [bordeo/ha-bticino-c100x](https://github.com/bordeo/ha-bticino-c100x) (prosecuzione di *alpichlabs/ha-bticino-c100x*, non più online) | Home Assistant: video e audio dal vivo, microfono (con HTTPS), evento campanello, apriporta, diagnostica SIP | **sì, solo Door Entry (1.x)** | **nuovo**: 10-20/11/2026, 0★, nessuna licenza | salva in HA email e password dell'app e si collega in SIP come un client in più; progetto giovanissimo; licenza assente |
| [DottoreTozzi/ha-bticino-c100x](https://github.com/DottoreTozzi/ha-bticino-c100x) | stesso approccio SIP (video, audio, apriporta, campanello), senza luce scale | sì, Door Entry (1.x) | **fermo** dal 16/8/2026, 1★, MIT; le istruzioni rimandano al repository alpichlabs non più disponibile | beta: l'autore consiglia di provarlo con la porta bloccata meccanicamente |
| [bordeo/scrypted-bticino-c100x](https://github.com/bordeo/scrypted-bticino-c100x) | plugin Scrypted: campanello video in Apple Casa, ascolto audio, risposta vocale facoltativa | sì, Door Entry (1.x) | nuovo (novembre 2026), 0★ | crea un proprio client SIP Legrand; il prebuffer di Scrypted va disattivato, altrimenti tiene impegnato il posto esterno |
| [robertomarturano/ha-btdoor-security-plus](https://github.com/robertomarturano/ha-btdoor-security-plus) | pulsante e interruttore apri-cancello per HA e Alexa | non chiaro | release candidate, 0★ | maturità e compatibilità incerte: da non usare ora |
| Integrazione ufficiale **Netatmo** di Home Assistant | la pagina HA "BTicino" rimanda a questa integrazione | non risulta gestire chiamate, video e serratura del citofono | ufficiale | non verificato direttamente: le pagine di home-assistant.io non erano raggiungibili da qui |

Non adatti al 100X: [grm/hass-c300x](https://github.com/grm/hass-c300x) e
[Mirmanero/ha-bticino_c300x](https://github.com/Mirmanero/ha-bticino_c300x)
funzionano in locale sul **300X**, usando OpenWebNet sulla porta 20000 dalla
LAN. Sul 100X di serie quella porta è bloccata.

### 3.2 Con firmware modificato (root): solo generazione 1.x

Tutti richiedono di scrivere un firmware modificato, di solito via USB con
MyHOME Suite (Windows) o con strumenti propri. **È un'azione rischiosa e, senza
competenze di recupero, di fatto irreversibile: non l'ho eseguita e non va
fatta senza una decisione esplicita.**

| Progetto | Cosa fa | 100X | Manutenzione | Rischi specifici |
|---|---|---|---|---|
| [daniel-sc/bticino-c100x-firmware-tools](https://github.com/daniel-sc/bticino-c100x-firmware-tools) | crea e scrive firmware per 100X 1.5.8 (hardware `02.*`): SSH, bridge MQTT, invio del video di chiamata a un ricevitore in LAN; scrittura via USB o SSH; macOS Apple Silicon e Linux x86-64 | **sì, specifico** | **molto attivo**: 3/12/2026, 9★, MIT, v0.4.0 | scrittura USB su Ubuntu sperimentale; le immagini generate contengono credenziali; gli aggiornamenti del produttore sono bloccati di default |
| [jorgeavlobo/intercom-firmware-tool](https://github.com/jorgeavlobo/intercom-firmware-tool) | app Windows: scarica e verifica il firmware ufficiale, poi crea un'immagine con MQTT e uno stream RTSP (ffmpeg + go2rtc) | sì (100X e 300X, 1.x) | attivo: 30/11/2026, 8★, MIT, 30 issue aperte | eseguibile non firmato (SmartScreen e antivirus possono segnalarlo); scrittura con MyHOME Suite |
| [fquinto/bticinoClasse300x](https://github.com/fquinto/bticinoClasse300x) | il progetto storico (dal 2020): firmware con SSH e `bticino_bridge` (MQTT, Apple Casa, dashboard web, REST, RTSP) | opzione 100X **non validata** | attivo: 10/11/2026, 143★, GPL-2.0, 32 issue aperte | MyHOME Suite che rifiuta il pacchetto ([#43](https://github.com/fquinto/bticinoClasse300x/issues/43)); SSH che smette di rispondere dopo qualche giorno ([#52](https://github.com/fquinto/bticinoClasse300x/issues/52)); problemi del driver USB su Windows ([#62](https://github.com/fquinto/bticinoClasse300x/issues/62)); la modalità "cloud survival" disattiva gli aggiornamenti OTA. Ha un [modello delle minacce](https://github.com/fquinto/bticinoClasse300x/blob/HEAD/THREAT_MODEL.md) da leggere prima |
| [enricleon-selfhosted/bticino-c100x](https://github.com/enricleon-selfhosted/bticino-c100x) | sostituisce il software del 100X 1.5.8: video, audio bidirezionale e apriporta in locale, integrazione HA via MQTT, opzione per tagliare il cloud BTicino | sì | fermo dal 18/8/2026, 1★, GPL-2.0 | installazione con `curl … \| sh` (esegue uno script scaricato) |
| [slyoldfox/c300x-controller](https://github.com/slyoldfox/c300x-controller) | servizio Node.js sul citofono: API HTTP (8080), MQTT, RTSP (6554), Apple Casa con registrazioni HKSV; usato dal plugin Scrypted `@scrypted/bticino` | sì (300X e 100X, 1.x) | rallentato: 22/5/2026, 49★, Apache-2.0 | va installato Node 17 sul citofono e aperto il suo firewall; servizi esposti in LAN da proteggere |
| [memphi2/ha-bticino-c300x](https://github.com/memphi2/ha-bticino-c300x) | Home Assistant con un agente locale sul citofono, senza cloud: rispondere alla chiamata, aprire la porta, luce, comandi di HA sul display | 100X 1.5.8 **sperimentale** ([#51](https://github.com/memphi2/ha-bticino-c300x/issues/51)) | molto attivo: 3/12/2026, 34★, Apache-2.0, v3.2.1 | richiede SSH da root e HA ≥ 2026.10; sul 100X non ancora confermato |
| [jorgeavlobo/bticino-classe100x-ha](https://github.com/jorgeavlobo/bticino-classe100x-ha) | Home Assistant via SSH e OpenWebNet: apre cancello e portoncino, diagnostica; campanello e video in roadmap | sì | attivo: 26/11/2026, 4★, MIT, 16 issue aperte | richiede SSH da root; contiene la migliore documentazione pubblica del protocollo |
| [quietloft/bticino-c100x-door-control](https://github.com/quietloft/bticino-c100x-door-control) | script Python che apre le porte via SSH | sì (1.5.8, hardware 02.07.0) | un solo commit (7/11/2026) | richiede SSH da root; note di sicurezza molto chiare |
| [nu00/c100x-dashboard](https://github.com/nu00/c100x-dashboard) | schermate personalizzate con dati di Home Assistant sul display del 100X | sì | fermo dal 24/7/2026, 3★ | richiede SSH e il controller della community |
| [miobio/homebridge-bticino-classe300x](https://github.com/miobio/homebridge-bticino-classe300x) | apriporta in Apple Casa (Homebridge) via SSH | sì, con il firmware di fquinto | maggio 2026, 0★ | l'esempio usa l'utente `root2` con password `pwned123`: se resta quella, chiunque sia in rete può aprire la porta |

Solo per 300X o non più mantenuti:
[davemajor/c300x-root](https://github.com/davemajor/c300x-root) (300X 2.0.2 e
3.0.6, via UART con saldature sulla scheda),
[davemajor/bticino-c300x-usb-root](https://github.com/davemajor/bticino-c300x-usb-root)
(300X 3.0.6 e C3X2),
[slyoldfox/c300x-dashboard](https://github.com/slyoldfox/c300x-dashboard) (fermo dal 2024),
r0bb10/BTicino-GO-Companion (archiviato).

### 3.3 Video in locale: cosa è possibile

| Situazione | Video | Come |
|---|---|---|
| 2.x, nessuna modifica | sì, dal vivo, in HA | WebRTC con segnalazione via cloud Netatmo (`bticino_intercom`); niente RTSP |
| 1.x, nessuna modifica | sì, dal vivo, in HA o Apple Casa | chiamata SIP/SRTP come fa l'app, con account e certificato forniti dal cloud Legrand (`bordeo/ha-bticino-c100x`, plugin Scrypted di bordeo) |
| 1.x, firmware modificato | sì, **RTSP locale** | c300x-controller (`rtsp://IP:6554/doorbell`), go2rtc di intercom-firmware-tool, bridge di fquinto, invio del video di chiamata (daniel-sc v0.4.0) |

### 3.4 Dal forum Home Assistant

*Pagine non apribili da questa sessione: sintesi dagli estratti di ricerca,
non sempre attribuibili a un thread preciso.*

Thread principali:

- [Bticino C100X/C300X (firmware v1) working on Homekit and via scrypted](https://community.home-assistant.io/t/bticino-c100x-c300x-firmware-v1-working-on-homekit-and-via-scrypted/506710):
  Apple Casa e Scrypted con 100X/300X; il titolo stesso lo limita al
  firmware v1. Il plugin `@scrypted/bticino` si appoggia a c300x-controller,
  quindi a un citofono modificato.
- [BTicino Door Entry for CLASSE300X13E](https://community.home-assistant.io/t/bticino-door-entry-for-classe300x13e/116517):
  il thread storico sui citofoni Classe in Home Assistant.
- [BTicino C300X for Home Assistant – Release 1.9.0](https://community.home-assistant.io/t/bticino-c300x-for-home-assistant-release-1-9-0/1012756):
  annunci di un'integrazione locale per il **300X**, senza cloud né MQTT
  (apriporta, luce scale, silenziamento della suoneria, video). Le versioni
  recenti aggiungono blueprint per gestire le chiamate e per l'apertura
  automatica con IA.

Cosa riportano gli utenti:

- la strada del cloud Netatmo richiede un citofono associato a Home + Security;
  i dispositivi con la vecchia app Door Entry non sono compatibili;
- un utente ha installato `bticino_intercom` da HACS al primo tentativo, senza
  toccare il citofono;
- secondo un altro utente, chi ha il firmware 2.x (Netatmo) non può modificarlo
  né installare firmware personalizzati, ma può usare `bticino_intercom`;
- sul forum sviluppatori Legrand l'API ufficiale risulta deprecata per il
  comando della serratura del 100X.

## 4. Sicurezza

### 4.1 Cosa risulta dalle fonti

- **Nessuna CVE pubblica** per Classe 100X o 300X. Gli avvisi BTicino nel
  registro Legrand riguardano altri prodotti: l'app Door Entry per HOMETOUCH
  (CVE-2022-46496, validazione dei certificati) e il Driver Manager F454
  (CVE-2019-25244)
  ([avvisi Legrand](https://www.legrand.com/cybersecurity/en/security-advisories);
  [NVD CVE-2019-25244](https://nvd.nist.gov/vuln/detail/CVE-2019-25244);
  [INCIBE CVE-2022-46496](https://www.incibe.es/en/incibe-cert/early-warning/vulnerabilities/cve-2022-46496)).
  Per il 300X Legrand dichiara la conformità a ISO/IEC 27000 e al GDPR
  ([Legrand Q&A](https://qna.legrand.com/hc/en-001/articles/44240146387217-How-is-the-data-security-of-my-Classe-300X-ensured)).
- **Superficie in LAN ridotta sul firmware 1.x di serie** (tabella del §1.3):
  firewall restrittivo, OpenWebNet chiuso alla LAN, SSH non avviato.
- **Aggiornamenti firmati:** l'aggiornamento via rete verifica una firma
  RSA-2048/SHA-256, quindi un firmware modificato si installa solo via USB, con
  accesso fisico al citofono
  ([jorgeavlobo, PROTOCOL.md §7](https://github.com/jorgeavlobo/bticino-classe100x-ha/blob/HEAD/docs/PROTOCOL.md)).
- **OpenWebNet usa una password numerica.** Quella di fabbrica (`12345`) è
  pubblica. Secondo l'analisi dell'app 300X fatta da fquinto, l'associazione al
  cloud la sostituisce con un codice dell'impianto, ma torna quella di fabbrica
  dopo un reset o quando si scollega l'ultimo utente
  ([fquinto, app-vs-bridge](https://github.com/fquinto/bticinoClasse300x/blob/HEAD/docs/app-vs-bridge.md)).
  Il 100X documentato da jorgeavlobo usa proprio `12345`. Sul 100X di serie la
  porta è filtrata; diventa un rischio se viene aperta, o su un 300X.
- **Il comando dell'apriporta (porta 30006) non ha autenticazione:** lo
  protegge solo il fatto di essere raggiungibile dall'interno del citofono.
  Aprire quella porta alla LAN equivale a lasciare un pulsante apriporta in rete.
- **Componenti datati:** kernel Linux 4.9 e dropbear 2017.75 nel firmware
  1.5.8. Non è una vulnerabilità di per sé, ma conta se si abilita SSH.
- **Il vero punto d'accesso è il cloud:** chi entra nel tuo account Door Entry
  o Netatmo può vedere la telecamera e aprire la porta da remoto.
- **Le modifiche fatte in casa aumentano la superficie:** SSH da root con
  password di esempio, firewall aperto per API e RTSP, aggiornamenti
  disattivati. Lo stesso vale per un Home Assistant esposto su Internet con
  automazioni di apertura.

### 4.2 Problemi sulla tua rete

Da valutare dopo la scansione. Gli script segnalano da soli i casi a rischio:
SSH o OpenWebNet raggiungibili, porte interne visibili, servizi di firmware
modificati.

### 4.3 Buone pratiche a costo zero

1. Password robusta e unica per l'account dell'app; verifica degli utenti
   invitati e dei telefoni associati; autenticazione a due fattori se l'app la
   offre.
2. Citofono su una rete separata (rete ospiti o VLAN IoT), se il router lo
   permette, con indirizzo IP riservato nel DHCP. Verifica poi che l'app
   funzioni ancora.
3. Nessun inoltro di porte dal router verso il citofono.
4. Firmware aggiornato dall'app ufficiale, finché non decidi diversamente.
5. In Home Assistant: account dedicato, nessuna apertura automatica senza
   condizioni strette, conferma prima di aprire, accesso remoto solo via HTTPS.

## 5. Idee concrete, dalla più semplice e sicura alla più avanzata

1. **Verifica e messa in sicurezza (nessun rischio).** Identifica la
   generazione (§2), esegui gli script (§1) e applica le buone pratiche (§4.3).
   Tempo: 30 minuti.
2. **Home Assistant via cloud, senza toccare il citofono (rischio basso).**
   - con **2.x**: `bticino_intercom` da HACS, con un account Netatmo dedicato
     invitato alla casa. Ottieni campanello con foto, storico chiamate,
     serratura, luce scale, video e conversazione da Chrome o Android;
   - con **1.x**: `bticino-door-entry-v1` per apriporta e luce (semplice, ma
     senza notifiche di chiamata e fermo da giugno), oppure
     `bordeo/ha-bticino-c100x` per video e campanello (più completo ma molto
     giovane). Provali con prudenza.
3. **Automazioni utili (sopra l'idea 2).**
   - notifica sul telefono con foto e pulsante "Apri" con conferma;
   - registro delle chiamate perse;
   - al suono: luce d'ingresso accesa di sera, annuncio sugli altoparlanti di
     casa, pausa di TV e musica;
   - archivio delle foto dei visitatori.

   I blueprint pronti sono in `bticino_intercom`. Evita l'apertura automatica
   a orario o con riconoscimento facciale: la porta va aperta solo da una
   persona che decide.
4. **Apple Casa, Alexa, Google (rischio medio).** Esponi da Home Assistant il
   campanello e la telecamera (bridge HomeKit di HA), oppure, con 1.x, usa il
   plugin Scrypted di bordeo, che non richiede modifiche. Per l'apriporta
   vocale imposta un PIN o una conferma, oppure non esporlo affatto.
5. **Avanzato: firmware modificato, solo 1.x (rischio alto).** Ottieni
   controllo locale senza cloud, RTSP per un NVR (es. Frigate), MQTT e
   schermate di HA sul display. Lo strumento più mirato per il 100X è
   `daniel-sc/bticino-c100x-firmware-tools` (macOS/Linux); su Windows
   `jorgeavlobo/intercom-firmware-tool`. Prima di pensarci servono: un piano B
   per aprire la porta, accettare la perdita della garanzia e degli
   aggiornamenti ufficiali, una chiave SSH dedicata, nessuna esposizione su
   Internet e una rete separata. **Da fare solo su tua decisione esplicita.**

## 6. Prossimi passi

1. Dimmi **quale app usi** (Door Entry o Home + Security) e, se la vedi, la
   versione firmware.
2. Esegui `strumenti/scan_citofono.py` (o la versione PowerShell) e incollami
   `report.txt`, oppure continua il lavoro in una sessione di Claude Code sul
   tuo PC.
3. Dimmi se hai già **Home Assistant** e dove gira (Raspberry, NAS, VM): così
   scelgo con te l'idea 2 adatta.

---

### Fonti

Progetti e documentazione tecnica (letti direttamente):
[bticinoresearch/projects](https://github.com/bticinoresearch/projects) ·
[bticino_intercom](https://github.com/k-the-hidden-hero/bticino_intercom) ·
[pybticino](https://github.com/k-the-hidden-hero/pybticino) ·
[bticino_ha_extras](https://github.com/k-the-hidden-hero/bticino_ha_extras) ·
[bticino-door-entry-v1](https://github.com/adaofeliz/bticino-door-entry-v1) ·
[bordeo/ha-bticino-c100x](https://github.com/bordeo/ha-bticino-c100x) ·
[bordeo/scrypted-bticino-c100x](https://github.com/bordeo/scrypted-bticino-c100x) ·
[DottoreTozzi/ha-bticino-c100x](https://github.com/DottoreTozzi/ha-bticino-c100x)
e il suo [documento sul protocollo](https://github.com/DottoreTozzi/ha-bticino-c100x/blob/HEAD/docs/classe-100x-protocol.md) ·
[ha-btdoor-security-plus](https://github.com/robertomarturano/ha-btdoor-security-plus) ·
[grm/hass-c300x](https://github.com/grm/hass-c300x) ·
[Mirmanero/ha-bticino_c300x](https://github.com/Mirmanero/ha-bticino_c300x) ·
[daniel-sc/bticino-c100x-firmware-tools](https://github.com/daniel-sc/bticino-c100x-firmware-tools)
e il suo [PROTOCOL.md](https://github.com/daniel-sc/bticino-c100x-firmware-tools/blob/HEAD/docs/PROTOCOL.md) ·
[jorgeavlobo/intercom-firmware-tool](https://github.com/jorgeavlobo/intercom-firmware-tool) ·
[fquinto/bticinoClasse300x](https://github.com/fquinto/bticinoClasse300x),
con [app-vs-bridge](https://github.com/fquinto/bticinoClasse300x/blob/HEAD/docs/app-vs-bridge.md)
e [THREAT_MODEL](https://github.com/fquinto/bticinoClasse300x/blob/HEAD/THREAT_MODEL.md) ·
[enricleon-selfhosted/bticino-c100x](https://github.com/enricleon-selfhosted/bticino-c100x) ·
[slyoldfox/c300x-controller](https://github.com/slyoldfox/c300x-controller) ·
[memphi2/ha-bticino-c300x](https://github.com/memphi2/ha-bticino-c300x) ·
[jorgeavlobo/bticino-classe100x-ha](https://github.com/jorgeavlobo/bticino-classe100x-ha)
e il suo [PROTOCOL.md](https://github.com/jorgeavlobo/bticino-classe100x-ha/blob/HEAD/docs/PROTOCOL.md) ·
[quietloft/bticino-c100x-door-control](https://github.com/quietloft/bticino-c100x-door-control)
e le sue [note OpenWebNet](https://github.com/quietloft/bticino-c100x-door-control/blob/HEAD/docs/openwebnet-notes.md) ·
[nu00/c100x-dashboard](https://github.com/nu00/c100x-dashboard) ·
[miobio/homebridge-bticino-classe300x](https://github.com/miobio/homebridge-bticino-classe300x) ·
[davemajor/c300x-root](https://github.com/davemajor/c300x-root) ·
[davemajor/bticino-c300x-usb-root](https://github.com/davemajor/bticino-c300x-usb-root) ·
registro OUI IEEE tramite il [database di Wireshark](https://github.com/wireshark/wireshark/blob/master/epan/manuf-data.c).

Fonti consultate solo tramite estratti di ricerca (siti non raggiungibili da
questa sessione):
[guida Legrand Classe100X_README_v1](https://assets.legrand.com/pim/AUTRE/Classe100X_README_v1.pdf) ·
[BTicino, nuovo Classe 100X con Netatmo](https://www.bticino.com/news/new-classe-100x-with-netatmo) ·
[forum Legrand, Home + Security e 100X16E](https://developer.legrand.com/forums/topic/homesecurity-and-class-100x16e/) ·
[forum Netatmo, aggiornamento a 2.x](https://helpcenter.netatmo.com/hc/nl/community/posts/22795199140498-Upgrading-BTicino-Classe-100x-firmware-to-2-x) ·
[Legrand Q&A, sicurezza dei dati del 300X](https://qna.legrand.com/hc/en-001/articles/44240146387217-How-is-the-data-security-of-my-Classe-300X-ensured) ·
[avvisi di sicurezza Legrand](https://www.legrand.com/cybersecurity/en/security-advisories) ·
[NVD CVE-2019-25244](https://nvd.nist.gov/vuln/detail/CVE-2019-25244) ·
[INCIBE CVE-2022-46496](https://www.incibe.es/en/incibe-cert/early-warning/vulnerabilities/cve-2022-46496) ·
[Home Assistant, pagina BTicino](https://home-assistant.io/integrations/bticino) ·
thread del forum Home Assistant citati al §3.4 ·
[pacchetto npm @scrypted/bticino](https://www.npmjs.com/package/@scrypted/bticino).
