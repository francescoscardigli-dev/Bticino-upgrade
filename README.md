# Bticino-upgrade

A possible upgrade to bticino devices.

Analisi in sola lettura del videocitofono **BTicino Classe 100X16E**: cosa
espone in rete, quali progetti della community esistono (Home Assistant,
firmware modificati, video in locale), rischi di sicurezza e idee concrete.

| Contenuto | Dove |
|---|---|
| Report completo, in italiano | [report/analisi-classe-100x.md](report/analisi-classe-100x.md) |
| Script di scansione della rete (Python e PowerShell, sola lettura) | [strumenti/](strumenti/) |
| Istruzioni per usare gli script | [strumenti/LEGGIMI.md](strumenti/LEGGIMI.md) |

**Stato:** scansione della rete fatta il 4 dicembre 2026. Il citofono
(firmware 2.x, app Home + Security) non espone alcuna porta TCP alla rete di
casa: dettagli nel report, §1.4. I risultati grezzi delle scansioni finiscono
in cartelle `risultati_scan_*`, escluse da git perché contengono indirizzi IP
e MAC della rete.
