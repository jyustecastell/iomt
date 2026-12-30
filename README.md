# IoMT · Protocol experimental amb proves temporals

Des del directori iomt, amb Rust 1.94, cc i OpenSSL 3 amb capçaleres. A macOS ARM s'utilitza /opt/homebrew/opt/openssl@3. Per a una altra instal·lació, exportau OPENSSL_DIR amb el prefix d'OpenSSL. No requereix descarregar crates.

    cargo run --release --offline --bin protocol
    cargo test --release --offline
    cargo run --release --offline --bin protocol -- bench > nova_prova.csv

El binari iomt continua executant el pilot anterior. El nou binari és protocol. La demostració usa exclusivament dades sintètiques. demo.txt recull una execució. Els instants són mil·lisegons relatius. Les claus i els nonces canvien a cada execució.

## El protocol

El sensor produeix un flux d'esdeveniments d'un únic `streamId`. Cada registre porta un segell amb `recordSeq`, temps UTC, època i temps monotònic, l'esdeveniment i una sal aleatòria independent de 128 bits. La fulla de Merkle combina el segell públic amb el compromís del contingut privat. Així es pot verificar un interval temporal i deixar ocults els valors mèdics dels registres frontera.

Quan el lot assoleix la capacitat, el termini o un esdeveniment de tancament, el sensor signa una capçalera `COSE_Sign1` amb Ed25519 sobre CBOR determinista. La capçalera inclou l'arrel de Merkle incremental, l'enllaç criptogràfic amb el lot anterior, el resum de les metadades d'estat, `batchSeq` i els índexs primer i darrer. `sampleSeq` avança només amb les lectures. La màquina d'estats registra connexió, pausa, error, cadència variable, reinici, ajust de rellotge i la resta d'esdeveniments operacionals. Els heartbeats són configurables i reconstrueixen el context; el prototip no empra checkpoints.

El mòbil simula el processament edge. Valida la credencial local del fabricant, reassembla fragments, reprodueix l'estat, desa el lot amb AES-256-GCM i signa l'ACK després de sincronitzar l'emmagatzematge. El sensor allibera el lot pendent quan accepta aquest ACK. Els lots invàlids, duplicats inconsistents o fora d'ordre es rebutgen.

Una consulta `[a, b)` travessa un o diversos lots, lliura en clar els registres de l'interval i adjunta les dues fronteres estrictes fora de `[a, b)`. El verificador comprova signatures, encadenament, arrel i continuïtat temporal. Si falta una frontera, la consulta queda pendent. Amb l'historial privat, el mòbil pot comptar intents absents, errors i incertesa de cobertura. El metge no rep aquest context en la prova ordinària.

## Funcionalitats implementades

| Funcionalitat | Estat |
| --- | --- |
| Signatura Ed25519 i SHA-256 | ✅ |
| Serialització CBOR determinista | ✅ |
| Signatures COSE_Sign1 | ✅ |
| Arbre de Merkle incremental | ✅ |
| Nonces independents de 128 bits | ✅ |
| Encadenament criptogràfic de lots | ✅ |
| Comptadors recordSeq, sampleSeq i batchSeq | ✅ |
| Esdeveniments operacionals i màquina d'estats | ✅ |
| Heartbeats configurables sense checkpoints | ✅ |
| Freqüència de mostreig variable | ✅ |
| Proves temporals amb fronteres privades | ✅ |
| Consultes entre múltiples lots | ✅ |
| Detecció d'omissions i duplicats | ✅ |
| Emmagatzematge xifrat AES-256-GCM | ✅ |
| Fragmentació i confirmacions ACK signades | ✅ |
| Processament edge al mòbil | Simulat |
| DID i credencial del fabricant | Prototip local |
| Comunicació Bluetooth | Simulada |

## Reproducció de l'apartat 18.5

El registre d'inici i una lectura a 0 ms donen context abans de la consulta [1000,3601000). Els canvis d'estat tenen prioritat sobre l'intent del mateix instant. El sensor passa per 900 s a 1 Hz, 300 s desconnectat, 600 s a 1 Hz, 900 s a 2 Hz, 300 s de pausa i 600 s a 1 Hz. Falla cada intent múltiple de 260. El tancament a 3601000 ms fa de frontera. S'esperen 3.885 lectures, 15 fallades i 8 heartbeats. La demostració també presenta un interval amb activitat sense mesures, un interval buit i un extrem pendent.

## On modificar el model

Els fitxers següents són dins src/bin/protocol.

- main.rs defineix el sensor, l'estat i els registres. Sensor::new rep capacitat, durada i cadència en ms. Per defecte a la traça són 1000, 300000 i 60000. tick(t,false) simula el temporitzador sense captura. emit i read avancen el temps amb prioritat de captura. flush consolida un lot. No hi ha checkpoints.
- experiment.rs conté hour, el banc de proves i l'execució. El període de mostreig és enter en ms, amb tolerància zero. Un període zero representa una política adaptativa amb entrades desconegudes. Rate fixa també la fase. S'usa un únic sensor amb estats excloents. Els esdeveniments d'error semàntic incrementen alertes i es conserven.
- wire.rs i decode.rs defineixen el perfil CBOR posicional de la versió 1. Els camps segueixen l'ordre dels mètodes wire, body i metadata. Els codis d'esdeveniment són a Event::wire. Read empra bpm enters amb unitat 1 i qualitat 100. La capçalera afegeix al final un indicador signat de retrocés UTC acumulat. COSE_Sign1 amb etiqueta 18, alg -8, kid protegit, AAD extern buit i Ed25519. El lector reconstitueix i compara els bytes canònics. Perfil propi pendent de validació amb una segona biblioteca.
- merkle.rs implementa l'arrel incremental, l'arbre complet i la multiprova contigua. Els prefixos 00, 01, 02, 03 i 04 separen fulla, node, enllaç, contingut i metadades respectivament.
- edge.rs valida credencial de laboratori i repte, reassembla fragments, comprova continuïtat, reprodueix l'estat, desa amb AES-256-GCM i signa l'ACK després de sincronitzar. La demo simula una clau de sessió compartida i empra una altra clau de custòdia. Els fitxers temporals es retiren al final. Els lots invàlids es rebutgen sense ACK. No hi ha un arxiu de quarantena permanent.
- query.rs construeix i verifica [a,b) amb capçaleres de lots adjacents o veïns amb contingut ocult. El verificador rep el flux, la clau pública i la consulta de fora de la prova. Exigeix dues fronteres estrictes segons el perfil. Pending indica que en falta una. Clock suspèn la generació de proves del flux si hi ha retrocés conegut. Un verificador sense una referència recent depèn de la hipòtesi d'un historial únic i ordenat. La prova no demostra actualitat ni absència de captures físiques. Edge::coverage requereix l'historial privat verificat i diferencia intents absents, errors i incertesa. El metge no rep aquest context en la prova ordinària.
- tests.rs recull E1–E12, proves de manipulació i comprovacions de cobertura local.

## Mesures de protocol.csv

Sis mides de lot, 250 Hz, una ronda prèvia, 11 repeticions per fila o 5 per a 5.000 registres. Mediana i p95 en microsegons de rellotge. Amb tan poques rondes el p95 és el màxim. Resultats exploratoris d'ordinador.

R1, R2, R3 i A comparen signatura individual, resum pla, arrel simple i arrel separada sobre els mateixos registres precreats. bytes compta només signatures en aquestes files. La interfície OpenSSL importa la llavor en cada signatura. C_sensor inclou inicialització, nonces, captura simulada, arbre i signatura. C_mobile mesura la validació del lot descodificat. En C es compten bytes del paquet CBOR sense transport. B_prove i B_verify mesuren generació sense memòria cau i verificació de proves sobre un lot de mesures entre dos lots veïns. El sufix indica percentatge enter truncat amb un mínim d'una lectura per als rangs positius. bytes mesura la prova codificada, sense incloure la petició. La serialització de la prova queda fora del temps. No s'han d'interpretar les files com una comparació de sistemes complets amb costos equivalents.

## Límits de recerca

Simulació local en un procés. La vinculació amb el pacient es representa per un streamId aleatori. DID d'exemple i acreditació signada local, sense resolució DID, VC/VP interoperables, revocació o autorització clínica. El transport simula fragments de 180 bytes i lliurament fora d'ordre. No implementa BLE, negociació real de claus, recuperació persistent del sensor després de tall elèctric ni xarxa externa. La presentació es verifica en memòria. No s'han mesurat energia, RAM de maquinari ni tota la graella factorial de la secció 25. No emprar amb dades de pacients.

## Què queda pendent per a la tesi

Aquest prototip ja permet iniciar l'avaluació experimental del protocol. Queden pendents la integració SSI interoperable, Bluetooth real, la persistència del dispositiu davant talls d'alimentació i les mesures de memòria i consum energètic sobre maquinari representatiu.

La part que consider més interessant científicament és la verificació de la completesa temporal amb divulgació selectiva, especialment perquè ara podem experimentar amb intervals sense lectures, justificar interrupcions i detectar omissions sense revelar els valors mèdics dels registres frontera.

---

# IoMT · Experiment pilot
Rust 1.94, compilador C i OpenSSL 3 (libcrypto, capçaleres incloses). Provat a macOS arm64 amb OpenSSL 3.6.2. A macOS el directori per defecte és /opt/homebrew/opt/openssl@3. Si cal, definiu OPENSSL_DIR amb el prefix local.

    cargo test --release --offline
    cargo run --release --offline > nova_execucio.csv

results.csv conserva la primera execució. Microsegons per operació sobre tot el lot, excepte proof_cached (extreure la prova amb arbre ja disponible) i range_verify (verificar el 10% i la signatura). Una ronda d'escalfament per fila. Mediana i p95 per rang més proper. Temps de rellotge amb assignacions internes, sense generació de claus, sensors, disc, xarxa ni resolució DID. Ordre fix. Cal repetir en maquinari objectiu.

Mostra sintètica de 24 bytes amb índex, segon Unix i valor u64 big-endian. sign_each signa directament cada mostra, sense metadades de lot. flat i merkle inclouen el càlcul del resum i una capçalera signada amb identificador fictici, lot 1 i predecessor nul. La verificació completa refà el resum. SHA-256 amb prefix 00 per fulla i 01 per node intern. Es promociona el darrer node sense parella. L'interval és conegut pel verificador, [400,500) per al lot de 1.000. La prova conté els germans necessaris d'esquerra a dreta per nivell, des de baix. No valida temps reals ni continuïtat entre lots.

La interfície C usa EVP d'OpenSSL en un únic fil. Xifrat AEAD separat sobre les mostres en clar, sense capçalera, amb clau de prova efímera i comptador de nonce de 96 bits únic per execució. No utilitzeu aquest banc de proves amb dades clíniques. En un desplegament cal separar claus per ús i algoritme, gestionar nonces persistents, autenticar context i controlar permisos. Les fulles sense sal poden revelar valors predictibles. Afegiu sal aleatòria secreta independent per mostra i compartiu només les sals autoritzades. Repetiu les mesures amb aquest cost.

Les comprovacions durant l'execució inclouen alteració d'una mostra, omissió, recompte incorrecte i etiqueta AEAD incorrecta. El test independent recorre tots els intervals no buits de lots d'1 a 33 i comprova també proves alterades i sobrants.
