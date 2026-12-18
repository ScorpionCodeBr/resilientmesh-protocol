# ResilientMesh Protocol (RMP)

<!-- Tagline atraente e de alto impacto -->
**Um protocolo aberto e descentralizado de rede mesh híbrida (Wi-Fi/Bluetooth/LoRa) para mensageria de emergência, resiliência em desastres naturais e contingência financeira offline.**

> **Status — v1.0, spec congelada (dez/2026).** O núcleo do protocolo
> existe e funciona: pacotes assinados, roteamento multi-hop,
> store-and-forward, cifra de ponta a ponta, canal oficial autenticado e
> intenção de pagamento assinada — mais a codificação compacta CBOR:
> uma mensagem curta tem agora ~175 bytes em vez de ~515, então cabe
> num frame LoRa de 200 bytes, e mensagens longas o atravessam como
> fragmentos (um texto de 500 caracteres viaja em 6 fragmentos; ver
> abaixo) — e desde a v0.4, fragmentos perdidos são reenviados: o
> receptor confirma com ACK os fragmentos que já tem (bitmap) e o
> remetente reenvia só os que faltam, então um texto de 500 caracteres
> pelo LoRa com perda (10% dos frames perdidos) chega 10 vezes em 10,
> contra 6 em 10 sem retransmissão — e desde a v0.5, os nós se
> descobrem com beacons de presença assinados e a primeira mensagem
> para um vizinho descoberto já é cifrada automaticamente, sem troca
> manual de chaves — e desde a v0.7, as chaves podem ser rotacionadas
> e revogadas com anúncios assinados (197/175 bytes, ainda cabendo num
> frame LoRa), e pacotes unicast roteiam direto para o próximo salto
> em vez de inundar (roteamento distance-vector inspirado no Babel —
> custo medido igual ao caminho mais curto). Desde a v0.6 há também um **app Android** (Kotlin)
> com transportes reais de BLE e Wi-Fi Direct e uma tela única — o APK
> agora **compila aqui**, mas **nunca foi instalado nem rodado num
> celular**: o núcleo Kotlin está verificado (440 testes,
> formato de fio idêntico ao Python). Ver
> [`android/BUILD.md`](android/BUILD.md) e
> [`docs/FIELD_TEST.md`](docs/FIELD_TEST.md). Os transportes de rádio
> (BLE e LoRa) na referência Python são **simulados**; o único transporte
> real lá é TCP sobre localhost. Leia as
> [limitações honestas](#-limitações-honestas) antes de usar — um
> protocolo de emergência que exagera é perigoso.

---

## 📌 Visão Geral

Em cenários de catástrofes naturais, a infraestrutura tradicional de telecomunicações (redes celulares e internet) é frequentemente a primeira a colapsar, isolando comunidades e inviabilizando o socorro imediato e operações econômicas vitais.

O **ResilientMesh Protocol (RMP)** nasce com a missão de transformar dispositivos do dia a dia — como smartphones, wearables, notebooks e smart TVs — em nós dinâmicos de uma rede de comunicação autônoma, descentralizada e soberana. O objetivo principal é garantir que a informação continue fluindo e salvando vidas, mesmo em condições de blecaute total de conectividade.

Este é um projeto **Open-Source** focado na especificação, arquitetura e implementação de um protocolo de camada de rede e aplicação de código aberto.

---

## 🚀 Como rodar

Você precisa de Python 3.11+ e internet no primeiro `pip install`
(no Windows, troque `.venv/bin/` por `.venv\Scripts\`):

```bash
git clone https://github.com/ScorpionCodeBr/resilientmesh-protocol.git
cd resilientmesh-protocol
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/demo_mesh.py   # demo primeiro: ~3 s, 11 cenários
.venv/bin/python -m pytest -q -rs       # suíte completa: espere vários
                                        # minutos (mais na primeira vez,
                                        # enquanto os harnesses de interop
                                        # Rust/Kotlin compilam)
```

Skips no resumo do pytest são esperados quando faltam toolchains
opcionais (Node.js, Cargo, ou JDK 17 / rota Gradle para os testes
de interop Kotlin); `-rs` mostra o motivo de cada skip. Uma suíte
de interop pulada significa que aquele par de linguagens **não**
foi verificado na sua máquina — não é um passe.

A demo mostra 3 nós em linha (A — B — C), em que **A não alcança C
diretamente**: a mensagem chega a C passando por B (multi-hop), o SOS
chega a todos, e um nó offline recebe a mensagem guardada quando volta.

Dois nós **reais** conversando por TCP (dois terminais):

```bash
# terminal 1
.venv/bin/python -m rmp.cli keygen --out ana.pem --name Ana
.venv/bin/python -m rmp.cli node --identity ana.pem --name Ana --port 9001 --peer 127.0.0.1:9002
# terminal 2
.venv/bin/python -m rmp.cli keygen --out bia.pem --name Bia
.venv/bin/python -m rmp.cli node --identity bia.pem --name Bia --port 9002 --peer 127.0.0.1:9001
```

A descoberta é assimétrica no início: cada nó emite beacon
imediatamente ao iniciar, depois a cada 30 s. A Ana iniciou
primeiro, então o primeiro beacon dela foi para o nada (a Bia
ainda não estava escutando); o primeiro beacon da Bia chega à Ana
na hora, então a Ana vê a Bia em segundos — mas a Bia pode não ver
a Ana em `/peers` por até 30 s, até o próximo beacon da Ana. Isso
é o temporizador, não uma falha.

No terminal da Ana:

```
rmp> /peers
  <node_id completo da Bia> Bia link 100%
rmp> /msg Bia olá da Ana
(message to <8 primeiros caracteres do id da Bia>... sent to 1 known neighbor(s) — delivery not confirmed yet; also queued for retry)
rmp> /sos preciso de ajuda no abrigo
(SOS sent to 1 known neighbor(s) — delivery not confirmed yet; also queued for retry)
rmp> /help
rmp> /quit
```

No terminal da Bia as mensagens chegam sozinhas (o texto é
decifrado para exibição — ele viajou cifrado de ponta a ponta,
porque a Ana aprendeu a chave da Bia pelo beacon dela):

```
[TEXT from <8 primeiros caracteres do id da Ana>] olá da Ana
rmp>
[SOS from <8 primeiros caracteres do id da Ana>] preciso de ajuda no abrigo
rmp> /inbox
  [TEXT] from <8 primeiros caracteres do id da Ana>: olá da Ana
  [SOS] from <8 primeiros caracteres do id da Ana>: preciso de ajuda no abrigo
rmp> /quit
```

"Sent to N known neighbor(s) — delivery not confirmed yet"
significa que o pacote saiu para os vizinhos que este nó conhece;
esses envios não têm ACK, então a entrega não está provada. "Also
queued for retry" na primeira mensagem é normal via TCP: um
beacon sozinho não prova que o destino é alcançável (SPEC seção
6.4), então o pacote é transmitido **e** mantido em
store-and-forward até o destino ser provado alcançável. "Queued
for retry" sem "sent to" significa que nenhum vizinho conhecido
foi alcançado e o pacote está só guardado, retentado quando um
vizinho aparecer. `/msg` também aceita prefixo único do
`node_id`. A fila é limitada por quantidade e por
bytes (500 pacotes e 8.000.000 de bytes de pacotes JSON codificados,
os mais antigos descartados primeiro, sem cota por origem — SPEC,
seção 4.3), e um arquivo de fila que não pode ser escrito (disco
cheio, por exemplo) nunca derruba um envio ou um recebimento: o
pacote fica na fila em memória, a CLI avisa "queued in memory only"
na hora, e reiniciar antes do próximo salvamento bem-sucedido o
perderia. `keygen` recusa sobrescrever identidade existente
(`--force` só para substituir de verdade).

As outras implementações têm quickstarts próprios:
[JavaScript](impl-js/README.md#quickstart-two-nodes-in-memory),
[Rust](impl-rs/README.md#quickstart) e
[Kotlin (`:core`)](android/core/README.md#quickstart).
---

## 🏛️ Arquitetura

```
rmp/            implementação de referência Python
  packet.py      formato do pacote, assinatura, serialização (JSON + CBOR)
  codec.py       codificação compacta CBOR — o pacote com ~175 bytes, cabe no LoRa
  fragment.py    fragmentação com remontagem — pacotes longos pelo LoRa
  ack.py         ACK por bitmap + reenvio de fragmentos perdidos (v0.4)
  presence.py    beacons de presença assinados + tabela de vizinhos + E2EE automático (v0.5)
  crypto.py      Ed25519 (assinatura) + X25519/ChaCha20-Poly1305 (E2EE)
  identity.py    chaves do nó; node_id = SHA-256 da chave pública
  router.py      inundação controlada (dedup por id + TTL + store-and-forward + limitação de taxa por origem + aliases de rotação, v0.7)
  routing.py     roteamento distance-vector inspirado no Babel (v0.7) — tabela de rotas, frames de atualização assinados
  limits.py      limitação de taxa por nó com bloqueio temporário (v0.7) — defesa contra DoS
  rotation.py    rotação e revogação de chaves (v0.7) — anúncios assinados, registro
  store.py       fila de pacotes guardados para entregar depois
  node.py        o nó: junta tudo (API do aplicativo)
  transports.py  perfis, meio simulado (Wi-Fi/BLE/LoRa) e TCP real
  payment.py     intenção de pagamento ASSINADA (fila p/ liquidação futura)
  broadcast.py   canal oficial autenticado (ex.: Defesa Civil)
  cli.py         linha de comando (keygen, demo, node)

android/        app Android (1.0.0) — Kotlin, rádios reais; o APK
                compila aqui (ver android/BUILD.md), mas nunca foi
                instalado nem rodado num celular
  core/          porte em Kotlin puro de rmp/ (formato de fio idêntico,
                 440 testes) — MeshNode, Packet, Cbor, Crypto, Fragment,
                 Ack, Presence, Rotation, Routing, Transport (interface)
  app/           transportes BLE + Wi-Fi Direct, MeshService em primeiro
                 plano, tela única (vizinhos, inbox, envio, SOS)
impl-js/         camada de fio + nó em JavaScript (vetores + interop vivo em simulação)
                 quickstart: impl-js/README.md
impl-rs/         camada de fio + nó completo em Rust (roteamento, ACKs, rotação, meio emulado, TCP loopback real, persistência de identidade + fila)
                 quickstart: impl-rs/README.md
android/core/    quickstart Kotlin: android/core/README.md
```

**Especificação completa:** [`docs/SPEC.md`](docs/SPEC.md) — formato do
pacote, tipos de mensagem, roteamento, criptografia, transportes,
pagamentos e o que a versão atual **não** faz ainda.

**Como funciona, em 30 segundos:** cada nó tem uma identidade (chave
pública); toda mensagem é assinada e viaja em pacotes com TTL; quem
recebe verifica a assinatura, entrega se for o destino e retransmite
se não for — assim a mensagem atravessa a malha de salto em salto até
chegar. Desde a v0.7, um nó que conhece uma rota para o destino envia
o pacote direto para o próximo salto em vez de inundá-lo
(roteamento distance-vector inspirado no Babel — custo medido igual
ao caminho mais curto), incluindo textos longos pelo LoRa, cujos
fragmentos são enviados salto a salto (medido: um texto de 500
caracteres custa 6 fragmentos × o caminho mais curto, contra centenas
inundados). Broadcasts, SOS e pacotes sem rota conhecida ainda inundam.
Se o destino estiver offline, o pacote é guardado e entregue
quando ele voltar.

---

## 🎯 Pilares Estratégicos e Casos de Uso

### 1. Mensageria de Socorro e Coordenação Humana
* **Comunicação Off-Grid:** Troca de mensagens de texto, geolocalização e alertas de emergência via conexões ponto a ponto (P2P), sem necessidade de operadoras ou servidores centrais.
* **Rede Multi-Hop Oportunista:** Cada dispositivo atua como um roteador. Se o dispositivo A não alcança o dispositivo C, a mensagem é propagada de forma segura através do dispositivo B, expandindo o alcance da rede organicamente.

### 2. Resiliência Financeira e Transações Offline
* **Contingência Bancária:** Em situações de isolamento de rede, a atividade econômica local trava. O RMP prevê uma camada criptográfica para permitir o enfileiramento e a validação ponta a ponto de transações financeiras críticas (como fluxos de pagamentos e transferências essenciais).
* **Sincronização Assíncrona:** As transações são assinadas digitalmente de forma offline, propagadas pela malha mesh e liquidadas assim que qualquer nó da rede restabelecer conexão com o backhaul da internet.

> ⚠️ **Honestidade:** a versão atual implementa a **intenção de pagamento
> assinada e enfileirada** — não a liquidação, nem a prevenção de gasto
> duplo offline (impossível sem registro central ou consenso). A assinatura
> prova quem prometeu e o quê, para cobrança posterior. Ver
> [`docs/SPEC.md`](docs/SPEC.md) (seção 8) e [`SECURITY.md`](SECURITY.md).

### 3. Intercomunicabilidade Universal (O Apelo aos Gigantes)
* **Ecossistema Aberto:** O protocolo foi desenhado para ser agnóstico. O objetivo de longo prazo é que grandes plataformas de mensageria e aplicativos bancários adotem e integrem o RMP nativamente.
* **Efeito de Rede Imediato:** Se uma grande plataforma de mensageria implementar este protocolo como uma camada de contingência em seu aplicativo mais usado, bilhões de smartphones no mundo se transformarão instantaneamente na maior rede de segurança e resgate do planeta.

---

## 🛠️ Arquitetura Tecnológica Proposta (Conceitual)

O protocolo opera de forma híbrida e adaptativa, otimizando o uso do hardware disponível:

1. **Camada de Enlace Física Atual (Ubíqua):**
   * **Wi-Fi Direct / Ad-Hoc:** Para transmissão de alta largura de banda a distâncias médias.
   * **Bluetooth Low Energy (BLE) / Bluetooth Mesh:** Para descoberta contínua de baixa energia, pareamento em plano de fundo e transmissão de pacotes leves (mensagens de texto).
2. **Camada de Enlace Futura (Nativa):**
   * **LoRa Mesh:** Defendemos e buscamos influenciar a indústria de hardware para que futuros chipsets de smartphones tragam integração nativa com frequências LoRa, permitindo comunicações de longo alcance (kilômetros) com consumo mínimo de bateria.
3. **Dispositivos Abrangidos:**
   * Smartphones (iOS/Android), smartwatches, aparelhos IoT, notebooks (Windows/Linux/macOS) e Smart TVs (atuando como repetidores estáticos de alto alcance dentro de residências).

> Na v0.2, Wi-Fi Direct, BLE e LoRa existem como **perfis simulados**
> (alcance, latência e perda configuráveis) para testar o protocolo.
> Mensagens curtas agora viajam pelo LoRa simulado como CBOR (~175 bytes
> em vez de ~515 como JSON), e as longas viajam como fragmentos: um texto
> de 500 caracteres atravessa o LoRa em 6 fragmentos de no máximo 200
> bytes, remontados pelo receptor antes do roteamento (maior texto que
> atravessa: ~14.900 caracteres). Desde a v0.4, fragmentos perdidos são
> reenviados: o receptor confirma com ACK os fragmentos que tem e o
> remetente reenvia só os que faltam (até 3 tentativas), então o mesmo
> texto de 500 caracteres pelo LoRa com perda chega 10/10 vezes em vez
> de 6/10 num enlace direto (multi-hop é menor; um cache limitado de
> reparo no relay recupera fragmentos perdidos a jusante quando o ACK
> assinado do destino chegou a ele — SPEC, seção 6.6). BLE e Wi-Fi Direct reais existem no app Android
> (v0.6, compila, nunca rodou num celular) — ver
> [`ROADMAP.md`](ROADMAP.md).

---

## ⚠️ Limitações honestas

1. **Sem rádio real verificado** — o código de BLE/Wi-Fi Direct compila no app Android, mas nunca rodou num celular; o LoRa é simulado (e TCP real em localhost). Revisão externa por pares e piloto comunitário são limites pós-v1.0 (SPEC, seção 14.4).
2. **O pacote JSON (~515 bytes) não cabe num frame LoRa de 200 bytes** — mas desde a v0.2 o mesmo pacote como CBOR (~175 bytes) cabe, então mensagens curtas viajam pelo LoRa, e textos longos viajam como fragmentos (um texto de 500 caracteres atravessa em 6 fragmentos; o maior texto que atravessa tem ~14.900 caracteres). Desde a v0.4, fragmentos perdidos são reenviados (ACK + reenvio só dos que faltam, até 3 tentativas), então uma mensagem longa pelo LoRa com perda geralmente chega — 10/10 no teste medido de enlace direto com 10% de perda, menos em vários saltos (SPEC, seção 6.6) — mas nem sempre.
3. **Sem anonimato contra observador global** — origem, destino e horário viajam legíveis.
4. **Sem proteção contra nó malicioso que descarta pacotes.** A inundação (DoS) é parcialmente defendida desde a v0.7: cada nó limita pacotes válidos por origem (30/minuto por padrão, bloqueio de 5 minutos ao ultrapassar) — mas uma inundação de pacotes *inválidos* ainda custa uma verificação de assinatura cada, e uma inundação Sybil ainda não é impedida. Os ACKs são assinados com Ed25519 desde a v0.7 (a chave do remetente viaja no frame e ainda cabe num frame LoRa), então um ACK forjado é rejeitado pelo remetente e só pode atrasar a entrega, nunca falsificá-la. Desde a v0.7, o roteamento adiciona mais uma brecha: um *vizinho* malicioso pode anunciar uma rota falsa e atrair tráfego para descartá-lo (as atualizações de rota são autenticadas para o vizinho, não para a origem da rota, como no Babel) — os pacotes continuam assinados de ponta a ponta, então ele pode atrasar ou descartar uma mensagem, mas nunca forjá-la nem lê-la.
5. **Sem garantia de entrega para pacotes curtos e broadcasts** — não há ACK para eles; o remetente não sabe se chegaram. Só pacotes longos unicast enviados com `send_text_reliable` são reenviados, e desistem após 3 tentativas.
6. **Pagamento offline não é validado nem liquidado** — só a intenção assinada é registrada (ver acima).
7. **Troca de chaves E2EE é automática para vizinhos diretos** (desde a v0.5: beacons de presença assinados) — mas um nó a três saltos ainda precisa da chave trocada fora da banda, e beacons provam que uma chave assinou uma mensagem, não que o nó está fisicamente perto nem que seu nome autodeclarado é verdadeiro.
8. **Chaves podem ser rotacionadas e revogadas desde a v0.7** (anúncios assinados, 197/175 bytes, ainda cabendo num frame LoRa) — mas um nó que perdeu a revogação continua aceitando a chave até o frame chegar, e um ladrão com a chave roubada pode rotacioná-la antes de o dono revogá-la.

Detalhes em [`docs/SPEC.md`](docs/SPEC.md) (seção 10) e [`SECURITY.md`](SECURITY.md).

---

## 🤝 Como Contribuir (Chamado à Comunidade)

**Atenção:** Eu sou o idealizador deste projeto, responsável pelo direcionamento estratégico, visão de produto e modelagem de negócios/impacto. Contudo, **não possuo background técnico em desenvolvimento de software**.

Para tirarmos este protocolo do papel e transformá-lo em um padrão global capaz de salvar vidas, **precisamos de você**.

Procuramos perfis de alto nível para cofundar e desenvolver este ecossistema:
* **Engenheiros de Redes e Protocolos:** Especialistas em roteamento dinâmico, redes ad-hoc, protocolos mesh (como BATMAN, OLSR, Babel) e engenharia de rádio.
* **Especialistas em Criptografia e Segurança:** Para desenhar a arquitetura de criptografia ponta a ponta (E2EE), prevenção de ataques de negação de serviço (DoS) na malha mesh e validação segura de transações offline.
* **Desenvolvedores Core (Rust, C++, Go):** Para construir a engine de baixo nível altamente eficiente e portátil para múltiplos sistemas operacionais.
* **Líderes de Open Source e Relações Governamentais/Corporativas:** Para nos ajudar a levar esta especificação técnica até comitês de padronização, as maiores plataformas de tecnologia e bancos centrais.

Leia [`CONTRIBUTING.md`](CONTRIBUTING.md) antes de abrir um PR.

---

## 🚀 Como Apoiar e Impulsionar

Se você não é desenvolvedor, mas acredita na causa:
1. Deixe uma ⭐ **Star** neste repositório para aumentar nossa relevância no GitHub.
2. Compartilhe o projeto em redes profissionais marcando engenheiros e decisores de tecnologia de grandes plataformas de mensageria e grandes instituições financeiras.
3. Abra uma **Issue** com ideias de arquitetura, artigos acadêmicos correlatos ou sugestões de parcerias.

---

## 📄 Licença

Este projeto é distribuído sob a licença **MIT**, garantindo que seja um bem público global, livre de royalties, altamente adotável por entidades públicas e privadas. Ver [`LICENSE`](LICENSE).

---

*"Quando as redes caem, a solidariedade e a tecnologia precisam permanecer de pé. Ajude-nos a construir a infraestrutura que salvará as próximas gerações em momentos de crise."*
