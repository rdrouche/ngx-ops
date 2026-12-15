# Changelog

## Non publié

### Ajouté (#110)
- **Verdicts vers le log store** : nouvelle source `analysis` (contrat `wire`, copies analyseur et log store) ; chaque alerte du détecteur devient un événement (`rule` = type d'alerte, `extra` = sévérité, résumé, chiffres clés) envoyé au shipper local via `SHIPPER_URL` / `SHIPPER_TOKEN`. Hook `Store.SetAlertHook` (un seul point d'entrée : `AddAlert`), `app.AlertEvent`. Sans `SHIPPER_URL`, aucun changement.
- **Nom de liste sur les hits blocklist** : l'analyseur expose `GET /api/blocklist-sources/lookup?ip=` (jeton `X-Analyzer-Token`) ; le shipper l'interroge (`LOGSHIP_ANALYZER_URL`, `LOGSHIP_ANALYZER_TOKEN`) et renseigne `rule` (première liste, ordre alphabétique) et `extra.lists` (toutes, ≤ 10). Délai 1,5 s, cache 10 min par IP, coupe-circuit 30 s après un échec : jamais bloquant, sans analyseur les hits partent sans nom de liste comme avant. Dashboard : URL et jeton transmis automatiquement au shipper quand l'analyseur est configuré.

## Shipper 0.1.0

### Ajouté
- `internal/decisions` : client léger des producteurs vers `POST /v1/events` du shipper (file bornée, retry court, perte comptée, jeton jamais journalisé, `http://` limité aux hôtes locaux). Branché sur le **WAF émulé** (`SHIPPER_URL` / `SHIPPER_TOKEN`, désactivé par défaut : aucun changement sans ces variables).
- `cmd/shipper` + `internal/shipper` : lecture des access logs nginx (tailer de l'analyseur) et envoi au
  log store via un tampon disque durable (fsync), position de lecture avancée seulement après écriture durable,
  reprise après crash via la position conservée avec chaque unité, sous-lots à clés d'idempotence déterministes.
- API HTTP locale : `POST /v1/events` (décisions des producteurs : WAF, blocklist, challenge, CrowdSec),
  `GET /status` (jeton local), `GET /healthz`. Le shipper est le seul point de sortie vers le log store.
- `internal/wire`, `internal/logsink` : copies de `nginx-logstore/pkg/{wire,logsink}` (logsink 0.2 : `Commit`,
  `PendingMeta`, sous-lots déterministes, fsync des unités).
- Dockerfile : troisième binaire `/usr/local/bin/shipper`, port interne 9181.

### Corrigé
- `internal/tail` : auto-blocage définitif du tailer quand un fichier disparaît entre le listage et le `stat`
  (`read()` reprenait `t.mu` déjà tenu par `Poll()`, par exemple rotation par renommage). Concerne aussi
  l'analyseur, le WAF émulé et la blocklist, qui utilisent ce tailer. Test de non-régression ajouté.
