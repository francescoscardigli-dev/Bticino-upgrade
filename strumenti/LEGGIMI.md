# Strumenti di scansione del citofono (sola lettura)

Due script equivalenti per il **passo 1 (rete)** dell'analisi: individuano il
videocitofono BTicino Classe 100X/300X sulla rete di casa e ne elencano le porte
TCP aperte. Vanno eseguiti **sul tuo PC**, collegato alla stessa rete di casa
del citofono (Wi-Fi o cavo). Scollega eventuali VPN: quando sono connesse
possono deviare o bloccare il traffico verso i dispositivi di casa.

| Script | Sistema | Requisiti | Collaudo |
|---|---|---|---|
| `scan_citofono.py` | Windows, macOS, Linux | Python 3.8 o successivo, solo libreria standard | collaudato su Linux con un citofono simulato e con output di esempio di Windows e macOS |
| `scan-citofono.ps1` | Windows | PowerShell 5.1 (già presente in Windows 10/11) | eseguito su Windows 11 contro un Classe 100X reale (firmware 2.x): scansione completa riuscita in circa 6 minuti |

Non serve installare nulla, nemmeno nmap.

## Cosa fanno

1. **Rete del PC**: IP, subnet e gateway, letti dalla configurazione locale.
2. **Individuazione**: leggono la tabella ARP del PC e cercano i prefissi MAC
   di BTicino (`00:03:50`), Legrand e Netatmo (`70:EE:50`), oltre a nomi host
   come `C1X-00-03-50-…`. Se il citofono non compare, inviano **un solo
   pacchetto UDP da 1 byte** (porta 9, "discard") a ogni indirizzo della subnet,
   solo per far popolare la tabella ARP, e la rileggono. È l'unico traffico
   verso gli altri dispositivi (si disattiva con `--no-sweep` / `-NoSweep`).
3. **Scansione**: **solo sull'IP che confermi**. Connessioni TCP semplici sulle
   porte 1-65535, con velocità limitata, più un secondo tentativo lento sulle
   porte note rimaste senza risposta.
4. **Riconoscimento dei servizi** sulle porte aperte:
   - lettura passiva del banner (si connette e ascolta, senza inviare nulla);
   - handshake TLS senza credenziali, per leggere versione e certificato;
   - sulle sole porte HTTP/RTSP note, una richiesta `HEAD /` o `OPTIONS`, la
     stessa che invierebbe un browser o un lettore video.

## Cosa NON fanno

- nessun login e nessuna password provata;
- nessun comando OpenWebNet o SIP (sulla porta 20000 si limitano ad ascoltare
  il saluto `*#*1##`, se c'è);
- nessuna modifica a citofono, router o PC;
- nessuna scansione delle porte di altri dispositivi;
- rifiutano di scansionare indirizzi che non siano IPv4 privati della rete di casa.

## Come usarli

Sequenza consigliata: prima l'individuazione, poi la scansione rapida, infine
quella completa.

### Python (Windows, macOS, Linux)

Verifica che Python ci sia: `python3 --version` su macOS/Linux, `py --version`
su Windows. Poi, dalla cartella `strumenti`:

```sh
python3 scan_citofono.py --discover-only          # 1. rete e individuazione
python3 scan_citofono.py --target 192.168.1.50 --quick   # 2. porte note, pochi secondi
python3 scan_citofono.py --target 192.168.1.50           # 3. tutte le porte, 2-4 minuti
```

Su Windows sostituisci `python3` con `py`. Senza `--target` lo script propone
i candidati trovati e chiede conferma prima di scansionare.

### PowerShell (Windows senza Python)

Apri **PowerShell** dal menu Start (non usare "Esegui con PowerShell" dal menu
del file: la finestra si chiuderebbe alla fine), vai nella cartella e lancia:

```powershell
powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -DiscoverOnly
powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -Target 192.168.1.50 -Quick
powershell -ExecutionPolicy Bypass -File .\scan-citofono.ps1 -Target 192.168.1.50
```

`-ExecutionPolicy Bypass` vale solo per quel comando e non modifica le
impostazioni di Windows. Con PowerShell la scansione completa dura circa
6 minuti.

### Opzioni

| Python | PowerShell | Effetto |
|---|---|---|
| `--target IP` | `-Target IP` | salta la scelta guidata (chiede comunque conferma) |
| `--discover-only` | `-DiscoverOnly` | solo rete e individuazione |
| `--no-sweep` | `-NoSweep` | niente pacchetti UDP di individuazione |
| `--quick` | `-Quick` | solo le ~75 porte note invece di 1-65535 |
| `--ports 1-1024,5061` | `-Ports '1-1024,5061'` | elenco di porte personalizzato |
| `--timeout 1.0` | `-TimeoutMs 1000` | attesa per porta: alzala (2 s) se il Wi-Fi è lento |
| `--rate 500` | (`-BatchSize 256`) | limite di velocità della scansione |
| `--no-tls` | `-NoTls` | niente handshake TLS sulle porte aperte |
| `--yes` | `-Yes` | nessuna conferma (con `--target`) |
| `--out CARTELLA` | `-OutDir CARTELLA` | dove salvare i risultati |

## Risultati

Ogni esecuzione crea una cartella `risultati_scan_<data-ora>` con:

- `report.txt`: lo stesso riepilogo mostrato a video, da incollare nella
  conversazione per l'analisi;
- `report.json`: gli stessi dati in formato strutturato;
- `certificato_porta_N.pem`: i certificati TLS letti, se ce ne sono.

L'elenco completo degli altri dispositivi della rete compare solo a video (se
il citofono non viene riconosciuto) e non viene salvato nei file.

## Impatto sulla rete

- Individuazione: al massimo un pacchetto UDP per indirizzo (253 su una rete /24).
- Scansione completa: circa 65.000 tentativi di connessione TCP verso il solo
  citofono, al massimo 500 al secondo, per 2-6 minuti (PowerShell è il più lento). Sul firmware di serie il
  firewall del citofono li scarta. Meglio farla in un momento senza chiamate.

## Alternativa con nmap (facoltativa)

Gli script rendono nmap superfluo. Se preferisci usarlo, installalo solo se lo
vuoi tu; questi comandi restano non invasivi (nessuno script NSE, nessun `-A`):

```sh
nmap -sn 192.168.1.0/24                                  # solo individuazione
nmap -Pn -sT -p- --max-rate 300 -oN porte.txt IP_CITOFONO
nmap -Pn -sT -sV --version-light -p PORTE_APERTE -oN servizi.txt IP_CITOFONO
```
