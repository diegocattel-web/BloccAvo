# BloccAvo

Programma portatile per bloccare i PC Windows di un laboratorio scolastico. Parte da una chiavetta USB, non si installa e lascia sempre liberi gli amministratori.

![La finestra di BloccAvo](immagini/bloccato.png)

## Cosa fa

| Pulsante | A cosa serve |
|---|---|
| **APPLICA** | Carica sul PC le regole dalla chiavetta |
| **SBLOCCA** | Toglie tutti i blocchi per fare manutenzione |
| **RIATTIVA** | Rimette i blocchi di prima |

Le spunte decidono cosa bloccare agli studenti:

- Impostazioni e Pannello di controllo
- sfondo, temi, colori, suoni e puntatori
- menu Start e barra delle applicazioni
- Desktop in sola lettura
- Gestione attività, Editor del Registro, Prompt dei comandi
- programmi non autorizzati, per esempio giochi e programmi su chiavetta
- app dal Microsoft Store, anche su Windows Pro
- Chrome ed Edge "puliti": alla chiusura si cancellano cronologia, accessi e password
- siti di giochi (elenco modificabile) ed estensioni dei browser
- PowerShell (facoltativo)

![Le spunte](immagini/cosa-bloccare.png)

## Requisiti

- Windows 10 o 11. È stato provato solo su Windows 11 Pro.
- Gli studenti usano account locali **non** amministratori.
- La password di un amministratore.

## Come si usa

1. Scarica lo ZIP dell'ultima versione da [Releases](https://github.com/diegocattel-web/BloccAvo/releases/latest).
2. Estrailo sulla chiavetta: contiene la cartella `BloccAvo`, già pronta.
3. In `Laboratori` copia la cartella `Esempio` e dalle il nome del tuo laboratorio.
4. Sul PC, da amministratore, fai doppio clic su `AVVIA_BloccAvo.cmd`.
5. Scegli il laboratorio e le spunte, poi premi **APPLICA**.

La guida completa è in [LEGGIMI.txt](LEGGIMI.txt).

## Attenzione

BloccAvo modifica il registro, i criteri di Windows, il firewall e i permessi del Desktop degli studenti. **Provalo prima su un solo PC** seguendo [COLLAUDO.txt](COLLAUDO.txt). Il programma è fornito senza garanzie.

Non sostituisce un antivirus o un filtro per la navigazione: serve a tenere in ordine i PC, non a fermare un attacco.

## Licenza

[MIT](LICENSE)
