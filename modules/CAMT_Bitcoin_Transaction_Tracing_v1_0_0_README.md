# CAMT Bitcoin Transaction Tracing v1.0.0

## Doel

Volg een Bitcoin-transactie-ID of adres in een bounded transactiegrafiek. De module reconstrueert concrete output-spends met outpoints (`txid:vout`), toont inputs, outputs, bedragen, blokstatus en confirmaties, en legt bronresponsen en analistnotities vast.

## Gebruik

1. Open **Intelligence → Bitcoin Transaction Tracing**.
2. Controleer het Esplora-endpoint. Standaard gebruikt de module `https://blockstream.info/api`. Vul een eigen endpoint in voor een zelfgehoste of organisatiebeheerde Esplora-dienst.
3. Voer een txid of Bitcoin-adres in. Kies de trace-richting en maximale diepte van 1–5 stappen.
4. Klik **Traceer**. Selecteer een transactie voor de ruwe input/output-informatie, bestedingen en herkomst.
5. Voeg desgewenst observaties, hypotheses of besluiten toe en exporteer het zaakdossier als JSON.

De module laadt geen transactie- of voorbeelddata bij het openen. **Importeer JSON** accepteert een object met `transactions` als lijst of dictionary, optioneel `edges`, `provenance`, `query`, `provider`, `direction` en `collected_utc`. Transacties in de lijst moeten de Esplora-transactievorm gebruiken en een geldige `txid` hebben.

## Databron en privacy

De module gebruikt de read-only Esplora HTTP API. Een adres of txid die naar een publieke Esplora-server wordt opgevraagd, wordt door die server ontvangen. Voor meer privacy kan een eigen Esplora-server worden gebruikt. Voer geen privésleutels, seed phrases of wallet credentials in; deze module vraagt er niet om en gebruikt ze niet.

De trace gebruikt Esplora-transactiedetails, adresgeschiedenis en output-bestedingsstatus (`outspends`). Een adreslookup is begrensd door de eerste providerrespons (tot 25 bevestigde transacties plus transacties in de mempool). De grafiek wordt begrensd op 80 transacties en maximaal vijf stappen om onbedoeld grote onderzoeken te voorkomen.

## Forensische grenzen

- Een txid of adres identificeert geen persoon.
- Een transactiepad toont on-chain input/output-relaties; het bewijst geen gemeenschappelijke eigenaar, controle of intentie.
- Een service- of exchange-label wordt niet automatisch opgezocht of als identiteit gepresenteerd.
- De SHA-256 is berekend over de ontvangen HTTP-respons. Dit is geen merkle-inclusion-proof of onafhankelijk bewijs dat de providerrespons de canonieke keten weergeeft.
- De module haalt alleen gegevens op. Zij ondertekent, verstuurt of broadcast geen transactie.
- Dit is een eerste versie voor Bitcoin-mainnet via Esplora-compatibele endpoints. De publieke Blockstream endpoint is de standaardbron; een eigen endpoint kan een andere keten aanbieden.

## CAMT-integratie

Framework v2+, NL/EN via CAMT-taalcontext, toepassing van de CAMT-thema-palette en registratie van een thema-refresh callback. Data API-operaties: `describe`, `check`, `trace`, `import_json`.
