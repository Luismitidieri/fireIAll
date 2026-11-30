# fireIAll

Gateway IPv4 com políticas de encaminhamento em nftables, inspeção de assinaturas com Suricata e detecção de anomalias com Zeek e Isolation Forest.

## Painel do gateway

Na raiz do projeto, com Python 3.9 ou posterior, execute `python3 -m painel` e abra `http://127.0.0.1:8765`. Para explorar a interface com dados simulados, inicie com `python3 -m painel --demo`.

```sh
python3 -m painel
```

O painel de uso real lê o journal do kernel, os arquivos `dados-suricata/ids/eve.json` e `dados-suricata/ips/eve.json` e os JSONL em `dados-gateway/alertas`. O histórico SQLite em `dados-gateway/painel` registra alterações observadas em `gateway/politica.nft` e `gateway/suricata-ips.nft`, com horário, hash e diferença de conteúdo. O painel registra as revisões ao iniciar e enquanto estiver rodando. Para registrar uma revisão com o painel desligado, use `python3 -m painel --registrar-politicas` depois de editar os arquivos.

O tráfego permitido e bloqueado reflete **eventos registrados pelo nftables**, cuja política limita a frequência de logs. A tabela mostra os registros recentes e o gráfico agrupa as amostras no período selecionado. No Suricata, os detalhes distinguem a ação da assinatura do veredito do pacote. [Campos do journal](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) · [Formato EVE](https://docs.suricata.io/en/suricata-8.0.5/output/eve/eve-json-format.html#event-type-alert)

O indicador **Ao vivo** confirma que o navegador está conectado ao canal de atualização. O painel verifica mudanças nos arquivos a cada segundo e consulta o journal direto em intervalos curtos. Cada sensor continua publicando no seu próprio ritmo. Use **Linhas por página** no rodapé da tabela para ver 25, 50 ou 100 registros. [Atualizações enviadas pelo servidor](https://html.spec.whatwg.org/multipage/server-sent-events.html)

Em **Sites**, o gráfico conta observações TLS, HTTP e DNS. Em **Alertas**, ele conta ocorrências do Suricata e da IA. A **Visão geral** usa o gráfico de Sites quando os registros do gateway estão indisponíveis e há uma fonte de domínios. Para acompanhar um teste de navegação, selecione **5 min** e observe a contagem na legenda.

Se sua conta não leu o journal do kernel, exporte os registros em outro terminal da VM e rode o painel com seu usuário. O parâmetro `--eve` aceita vários arquivos quando repetido, e `--ia` aceita um arquivo ou diretório JSONL.

```sh
install -d -m 700 dados-gateway
sudo journalctl -k --no-pager -o json --output-fields=MESSAGE \
  --grep='FIA_(ALLOW_WEB|ALLOW_DNS|DROP_FORWARD)' --since='24 hours ago' \
  --follow --lines=all > dados-gateway/trafego.jsonl
```

Ao abrir o painel a partir do Mac, encaminhe a porta da VM com `ssh -L 8765:127.0.0.1:8765 usuario@vm` e acesse o mesmo endereço local no navegador. O histórico mostra revisões dos arquivos. A aplicação continua sendo feita pelos comandos nftables documentados abaixo.

## Ver domínios observados

Abra a aba **Sites** no painel para ver o domínio, IP de origem, horário, sensor e tipo de observação. Filtre pelo IP do seu computador para investigar o próprio tráfego. HTTP usa o cabeçalho do host, TLS usa o nome do servidor quando visível e DNS indica consulta de nome. Os eventos podem vir tanto do navegador quanto de outros aplicativos. HTTPS protege o caminho e o conteúdo da página, e DNS criptografado ou ECH podem ocultar o domínio. [Registros do Zeek](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html) · [TLS Encrypted Client Hello](https://datatracker.ietf.org/doc/html/rfc9849)

**Na VM do gateway**, o painel lê `eve.json` do Suricata. Habilite `dns`, `http` e `tls` com `extended: yes` para TLS na lista `types` do `eve-log` do Suricata, junto dos eventos `alert`. O sensor da VM observa conexões que passam pela interface monitorada. Para testar a navegação pelo gateway, use um cliente conectado à LAN dele. [Formato EVE](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-format.html)

**Para ver o tráfego do próprio Mac**, instale o Zeek (`brew install zeek`). Na raiz do projeto, use um diretório novo de coleta. Confira a interface com `route -n get default | awk '$1 == "interface:" { print $2 }'`, use o nome encontrado no lugar de `en0` e inicie o Zeek com acesso de administrador. [Captura ao vivo com Zeek](https://docs.zeek.org/en/current/quickstart.html#live-traffic)

```sh
fia_raiz="$PWD"
mkdir -m 700 dados-sites && (
  cd dados-sites || exit 1
  sudo sh -c 'umask 022; exec "$@"' sh "$(command -v zeek)" \
    -b -C -i en0 "$fia_raiz/coleta/sites.zeek"
)
```

Abra um site no navegador e, em outro terminal na raiz do projeto, rode:

```sh
python3 -m painel --zeek-sites-dir dados-sites
```

Acesse `http://127.0.0.1:8765/#sites`. O perfil guarda os campos de domínio e conexão e desativa o buffer dos logs de sites. O analisador QUIC, disponível a partir do Zeek 6.1, registra nomes visíveis em conexões HTTP/3. Essas observações entram na série TLS. Encerre a coleta com `Ctrl+C` para fechar os arquivos. [Seleção de campos no Zeek](https://docs.zeek.org/en/lts/frameworks/logging.html) · [Log QUIC do Zeek](https://docs.zeek.org/en/current/reference/logs/quic.html)

## Bloquear TikTok, Instagram e domínios maliciosos no Mac

O fireIAll gera uma política para o dnsmasq. Cada `--bloquear` cobre o domínio informado e seus subdomínios. Use o domínio sem `https://`, caminho ou curinga. `--filtrar-malware` encaminha as demais consultas ao DNS da Cloudflare que filtra domínios classificados como malware ou phishing. Para usar seu próprio resolvedor, substitua essa opção por `--resolvedor IP`. [Manual do dnsmasq](https://dnsmasq.org/docs/dnsmasq-man.html) · [Cloudflare 1.1.1.1 for Families](https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families)

**Teste antes de mudar o DNS do Mac.** Rode na raiz do projeto e deixe o terminal aberto. [Pacote Homebrew](https://formulae.brew.sh/formula/dnsmasq)

```sh
brew install dnsmasq
python3 -m gateway.dns --bloquear tiktok.com --bloquear instagram.com \
  --filtrar-malware > dns-teste.conf
dnsmasq --test --conf-file="$PWD/dns-teste.conf"
dnsmasq --no-daemon --conf-file="$PWD/dns-teste.conf"
```

Em outro terminal, consulte o DNS local. TikTok e Instagram devem retornar `NXDOMAIN`. O domínio de teste da Cloudflare deve retornar `0.0.0.0` e `example.com` deve retornar um IP válido. Você pode testar o filtro sem visitar um site perigoso. [Domínios de teste da Cloudflare](https://developers.cloudflare.com/1.1.1.1/setup/#test-1111-for-families)

```sh
dig @127.0.0.1 -p 5354 www.tiktok.com
dig @127.0.0.1 -p 5354 www.instagram.com
dig @127.0.0.1 -p 5354 +short malware.testcategory.com
dig @127.0.0.1 -p 5354 +short example.com
```

**Aplique à navegação.** Pare o teste com `Ctrl+C` e inicie o resolvedor na porta padrão de DNS. `sudo` permite abrir a porta 53. [Manual do dnsmasq](https://dnsmasq.org/docs/dnsmasq-man.html)

```sh
python3 -m gateway.dns --porta 53 --bloquear tiktok.com --bloquear instagram.com \
  --filtrar-malware > dns-local.conf
sudo "$(command -v dnsmasq)" --keep-in-foreground --conf-file="$PWD/dns-local.conf"
```

Em **Ajustes do Sistema → Rede → Wi-Fi → Detalhes → DNS**, anote os servidores atuais e deixe `127.0.0.1` como único servidor. Feche e reabra o navegador para testar os sites. O navegador precisa usar o DNS do Mac para receber o bloqueio. Uma VPN ou um navegador com resolvedor próprio pode mudar o DNS usado. Mantenha o dnsmasq rodando enquanto o Mac apontar para ele. Para desfazer, restaure a configuração DNS anterior e depois pare o dnsmasq com `Ctrl+C`. [Ajustes de DNS no Mac](https://support.apple.com/pt-br/guide/mac-help/mh14127/mac)

Para bloquear outro domínio conhecido, gere a configuração com mais um `--bloquear` e reinicie o dnsmasq. O filtro automático depende da classificação do provedor e pode deixar passar um domínio malicioso recém-criado.

## Testar o gateway

O laboratório cria três redes isoladas na mesma VM, representando um cliente LAN, o gateway e um servidor WAN. Use Linux com kernel 6.3 ou posterior, `nft` com suporte a `destroy` (por exemplo, nftables 1.0.8 ou posterior), `iproute2`, `sysctl` e Python 3. Execute a partir da raiz do projeto. [Suporte no kernel](https://wiki.nftables.org/wiki-nftables/index.php/List_of_updates_since_Linux_kernel_3.13)

```sh
sudo python3 gateway/testar.py
```

O teste carrega a política duas vezes, confirma que o NAT troca o IP de origem pelo IP WAN do gateway e verifica conexões TCP e UDP permitidas e bloqueadas. Também confere os contadores e as regras de log carregadas. As interfaces e regras do laboratório ficam nos namespaces criados pelo teste.

Para ver o bloqueio no navegador, inicie um servidor HTTP na porta `8443` em um host de laboratório do lado WAN. Por exemplo, em um host configurado com o IPv4 `198.51.100.2`, rode `python3 -m http.server 8443 --bind 198.51.100.2 --directory "$(mktemp -d)"`. Confirme que o serviço responde a partir do lado WAN. Depois, abra `http://198.51.100.2:8443/` num cliente conectado à LAN do gateway e confira **Tráfego → Bloqueado**. O contador `encaminhamento_bloqueado` e o registro `FIA_DROP_FORWARD` no gateway também identificam a decisão. A captura Zeek no Mac observa a navegação. Neste teste, a decisão é aplicada pelo gateway Linux que encaminha o tráfego.

## Usar a política em uma VM dedicada

A [política nftables](gateway/politica.nft) permite TCP de saída nas portas 80 e 443, DNS via UDP ou TCP para o resolvedor configurado e tráfego de conexões estabelecidas ou relacionadas. O restante do tráfego encaminhado é descartado. Os contadores registram pacotes por regra, e os logs de novas conexões permitidas e descartes têm limite de frequência. [Manual do nftables](https://netfilter.org/projects/nftables/manpage.html)

1. Coloque a VM entre duas redes virtuais. Configure um IPv4 em cada interface, a rota padrão da VM pela WAN e o gateway padrão dos clientes pelo IP LAN da VM. Use `ip -br addr` e `ip route` para conferir a configuração.
2. Ajuste `lan_if`, `wan_if`, `lan_net` e `dns_resolver` no topo de `gateway/politica.nft`. Aplique a política pela console da VM. Cada reaplicação troca a tabela `inet firewall_ia` em uma transação e reinicia seus contadores. [Atualização atômica de regras](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement)

   ```sh
   sudo nft -c -f gateway/politica.nft
   sudo nft -f gateway/politica.nft
   sudo sysctl -w net.ipv4.ip_forward=1
   ```

3. Consulte os contadores e, em sistemas com systemd, os registros do kernel. `FIA_ALLOW_WEB`, `FIA_ALLOW_DNS` e `FIA_DROP_FORWARD` identificam as regras.

   ```sh
   sudo nft list table inet firewall_ia
   sudo journalctl -k -g 'FIA_'
   ```

Para encerrar o encaminhamento na VM dedicada e retirar a política, rode `sudo sysctl -w net.ipv4.ip_forward=0` e depois `sudo nft delete table inet firewall_ia`.

## Começar com o Suricata em modo alerta

Na VM Ubuntu do gateway, instale o Suricata, pare o serviço padrão para usar o sensor em primeiro plano e obtenha as assinaturas ET Open. [Pacote Ubuntu](https://packages.ubuntu.com/noble/suricata) · [Guia do Suricata](https://docs.suricata.io/en/suricata-8.0.8/quickstart.html#signatures)

```sh
sudo apt install suricata suricata-update
sudo systemctl stop suricata
sudo suricata-update
```

Na raiz do projeto, troque `fia-lan` e `192.0.2.0/24` pelos mesmos valores usados na política do gateway. O comando `preparar-ids` gera um arquivo em que ações de descarte e rejeição viram alertas. O Suricata carrega esse arquivo de modo exclusivo com `-S` e observa a LAN em modo passivo com `--pcap`. [Opções de linha de comando](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html)

```sh
fia_lan='fia-lan'
fia_home_net='[192.0.2.0/24]'
fia_regras='/var/lib/suricata/rules/suricata.rules'
install -d -m 700 dados-suricata dados-suricata/ids dados-suricata/ips

python3 -m gateway.suricata preparar-ids --regras "$fia_regras" --saida dados-suricata/ids.rules

fia_suricata() {
  sudo sh -c 'umask 022; exec "$@"' sh suricata -c /etc/suricata/suricata.yaml \
    --init-errors-fatal --set "vars.address-groups.HOME_NET=$fia_home_net" \
    --set capture.disable-offloading=false "$@"
}

fia_suricata -T -S "$PWD/dados-suricata/ids.rules" -l "$PWD/dados-suricata/ids"
fia_suricata --pcap="$fia_lan" -S "$PWD/dados-suricata/ids.rules" -l "$PWD/dados-suricata/ids"
```

Em outro terminal, reúna os eventos por assinatura. O resumo mostra a identidade `GID:SID:REV`, o número de ocorrências, a severidade e uma amostra com IPs e portas. Abra os eventos de uma regra específica com `--regra GID:SID:REV` para conferir horário, endereços e `flow_id`. Compare os horários e IPs com os alertas do Zeek quando fizer sentido. [Campos do EVE](https://docs.suricata.io/en/suricata-8.0.5/output/eve/eve-json-format.html#event-type-alert)

```sh
python3 -m gateway.suricata revisar --eve dados-suricata/ids/eve.json
```

### Ativar bloqueio para assinaturas revisadas

Quando a investigação justificar o bloqueio, copie o identificador da assinatura revisada para `fia_regra`. Use como entrada o mesmo conjunto de regras da etapa IDS. O comando aceita `--aprovar` mais de uma vez e exige um evento `allowed` da mesma revisão em `eve.json`.

```sh
fia_regra='GID:SID:REV' # substitua pelo valor mostrado em regra
python3 -m gateway.suricata preparar-ips --regras dados-suricata/ids.rules \
  --eve dados-suricata/ids/eve.json --aprovar "$fia_regra" --saida dados-suricata/ips.rules
```

Confira se `suricata --build-info` mostra suporte a NFQ. Ajuste as duas interfaces em `gateway/suricata-ips.nft` para corresponder à política principal. Com a política principal aplicada, encerre o IDS com `Ctrl+C` e use a função `fia_suricata` no mesmo terminal para validar e iniciar o IPS na fila 41. As opções abaixo usam a configuração padrão do pacote com as exceções de inspeção em modo permissivo. [Configuração de exceções](https://docs.suricata.io/en/suricata-7.0.15/configuration/exception-policies.html)

```sh
fia_suricata -T -S "$PWD/dados-suricata/ips.rules" -l "$PWD/dados-suricata/ips"
fia_suricata -q 41 -S "$PWD/dados-suricata/ips.rules" -l "$PWD/dados-suricata/ips" \
  --set stream.inline=yes --set stream.drop-invalid=no --set exception-policy=ignore \
  --set nfq.mode=accept --set nfq.fail-open=yes
```

Depois que o Suricata iniciar, carregue a fila na VM. A cadeia `forward` da tabela do IPS inspeciona, nas duas direções, o tráfego IPv4 LAN/WAN que passou pela política principal. O `bypass` permite que a política principal continue encaminhando quando a fila estiver sem um processo ouvindo. [Integração Suricata e nftables](https://docs.suricata.io/en/suricata-8.0.5/ips/setting-up-ipsinline-for-linux.html#nftables-configuration)

```sh
sudo nft -c -f gateway/suricata-ips.nft
sudo nft -f gateway/suricata-ips.nft
sudo nft list table inet firewall_ia_suricata
python3 -m gateway.suricata revisar --eve dados-suricata/ips/eve.json
```

Para voltar ao modo alerta, remova a fila com `sudo nft delete table inet firewall_ia_suricata`, pare o IPS e execute novamente o comando passivo. Para atualizar as assinaturas, gere outro arquivo IDS e revise os eventos das novas revisões antes de promover regras a `drop`.

## Monitorar a LAN do gateway com IA

Rode o Zeek na **interface LAN**, antes do NAT, para conservar os IPs dos clientes. A configuração de coleta do gateway fecha um `conn.<abertura>.<fechamento>.log` a cada cinco minutos. O `conn.log` aberto recebe os registros novos. Arquivos curtos de início e arquivos de desligamento recebem o prefixo `conn-parcial`. [Rotação de logs do Zeek](https://docs.zeek.org/en/lts/frameworks/logging.html#log-rotation-and-post-processing)

1. Na raiz do projeto na VM Linux, com o Zeek instalado e o ambiente Python preparado, abra um terminal para o sensor. Troque `fia-lan` pela interface que você definiu como `lan_if` na política.

   ```sh
   fia_raiz="$PWD"
   install -d -m 700 dados-gateway dados-gateway/lotes dados-gateway/treino dados-gateway/calibracao
   cd dados-gateway/lotes
   sudo sh -c 'umask 022; exec "$@"' sh "$(command -v zeek)" \
     -b -C -i fia-lan "$fia_raiz/coleta/gateway.zeek"
   ```

2. Deixe o sensor coletar períodos representativos de operação habitual. Em outro terminal, copie os lotes regulares mais antigos de `dados-gateway/lotes` para `dados-gateway/treino` e um conjunto posterior para `dados-gateway/calibracao`. Mantenha os nomes dos arquivos e use a mesma LAN nos dois conjuntos. O treino precisa de pelo menos dois padrões distintos de tráfego.
3. Na raiz do projeto, rode o monitor com seu usuário. Troque `192.0.2.0/24` pela sub-rede LAN que você definiu como `lan_net` na política.

   ```sh
   .venv/bin/python -m gateway.monitorar \
     --base-dir dados-gateway/treino \
     --calibracao-dir dados-gateway/calibracao \
     --lotes-dir dados-gateway/lotes \
     --saida dados-gateway/alertas \
     --origem-cidr 192.0.2.0/24
   ```

O monitor treina ao iniciar, consulta o diretório do sensor a cada dez segundos e avalia lotes fechados posteriores à calibração. Em cada lote, agrega por IP as conexões **registradas pelo Zeek durante aquele período**, inclusive as que começaram mais cedo. `lote_zeek` identifica o arquivo de origem no alerta. Um JSONL por lote registra a conclusão do processamento, inclusive com zero alertas. Mantenha esses arquivos para retomar de onde parou ou use outro diretório de saída para reavaliar o histórico. Use `--uma-vez` para processar os lotes disponíveis e encerrar. O monitor gera alertas, e o nftables aplica a política de encaminhamento.

## Rodar a demonstração

O protótipo foi testado com Python 3.9 e scikit-learn 1.6.1.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python firewall_ia.py demo
```

A demonstração usa registros sintéticos e inclui um backup fora do padrão, com cerca de 50 MB enviados em uma janela pelo IP `192.0.2.10`.

Para testar treino, calibração e avaliação em três períodos separados, rode `python firewall_ia.py demo --calibrada`.

## Coletar e analisar tráfego real

O Zeek pode observar a interface do Mac para um primeiro teste ou a interface LAN do gateway para acompanhar os clientes que passam por ele. Use uma interface da sua rede que você esteja autorizado a monitorar. A captura gera metadados de conexão, como IPs, portas e volumes. [Captura ao vivo com Zeek](https://docs.zeek.org/en/current/quickstart.html#live-traffic)

No Mac, instale o Zeek com `brew install zeek` e descubra a interface da rota padrão com `route -n get default | awk '$1 == "interface:" { print $2 }'`. Use o nome retornado no lugar de `en0`. [Zeek no Homebrew](https://formulae.brew.sh/formula/zeek)

Na raiz do projeto, crie um diretório novo para cada coleta e inicie o sensor. O modo `-b` carrega apenas a configuração de conexão do projeto e suas dependências. O `sudo` abre a interface de captura. [Execução do Zeek](https://docs.zeek.org/en/current/tutorial/invoking-zeek.html)

```sh
mkdir -m 700 captura-real
cd captura-real
sudo "$(command -v zeek)" -b -C -i en0 ../coleta/conexoes.zeek
```

Use a rede normalmente durante a coleta. Para o primeiro teste, deixe o Zeek rodar por alguns minutos enquanto usa aplicações que geram conexões novas. Pressione `Ctrl+C` para encerrar e fechar o `conn.log`. Ainda dentro de `captura-real`, ajuste a propriedade do arquivo para analisá-lo com seu usuário.

```sh
sudo chown "$(id -u):$(id -g)" conn.log
chmod 600 conn.log
cd ..
python3 firewall_ia.py analisar-captura --entrada captura-real/conn.log \
  > captura-real/alertas.jsonl
```

O comando usa os primeiros 60% dos intervalos com atividade para treino, os próximos 20% para calibração e os últimos 20% para avaliação, com arredondamento para intervalos inteiros. Cada intervalo mantém juntos todos os IPs observados naquele momento. O terminal mostra os totais e o JSONL recebe os alertas. Se houver poucos intervalos ativos ou pouca variação na base, faça uma coleta mais longa. Para um piloto, use períodos representativos separados com `detectar`.

## Usar os logs da sua rede

1. Colete `conn.log` em JSON com o Zeek em um ponto que veja o segmento que você quer monitorar. Para distinguir as máquinas internas pelo IP, capture do lado interno do NAT. Se você já tem uma captura autorizada em PCAP, o comando abaixo gera `conn.log` no diretório atual. Use diretórios separados para a base e a entrada. [Documentação do Zeek sobre logs em JSON](https://docs.zeek.org/en/current/tutorial/logs.html#json-logs)

   ```sh
   zeek -r captura.pcap LogAscii::use_json=T
   ```

2. Separe uma base histórica que represente o funcionamento habitual, incluindo horários de pico e tarefas agendadas. Reserve um período posterior distinto para avaliar os alertas. Use lotes de arquivos já fechados do mesmo ponto de coleta.

3. Passe os arquivos históricos em `--base` e os mais recentes em `--entrada`. Aceita JSON por linha e arquivos `.gz`. O filtro opcional `--origem-cidr` pode ser repetido para escolher várias sub-redes. Use a faixa real que você quer monitorar.

   ```sh
   python firewall_ia.py detectar \
     --base historico/conn.log \
     --entrada recente/conn.log \
     --origem-cidr 192.168.1.0/24 \
     > alertas.jsonl
   ```

## Calibrar e avaliar com dados posteriores

Use três períodos consecutivos ou separados por intervalos, na seguinte ordem. Divida os registros pelo `ts` do Zeek, que indica o início da conexão. Faça os cortes nos limites das janelas para que cada janela pertença a um único período. [Campos do `conn.log` no Zeek](https://docs.zeek.org/en/lts/scripts/base/protocols/conn/main.zeek.html)

| Opção | Dados | Finalidade |
|---|---|---|
| `--base` | Operação habitual, incluindo picos e rotinas agendadas | Treinar o Isolation Forest |
| `--calibracao` | Outro período de operação habitual | Ajustar a sensibilidade com dados que o modelo ainda não viu |
| `--entrada` | Período posterior, reservado para avaliação ou monitoramento | Gerar alertas e medir sua frequência |

```sh
python firewall_ia.py detectar \
  --base treino/conn.log.gz \
  --calibracao calibracao/conn.log.gz \
  --entrada avaliacao/conn.log.gz \
  --origem-cidr 192.168.1.0/24 \
  --contaminacao 0.02 \
  > alertas.jsonl
```

Com `--calibracao`, o valor `0.02` é a meta de **até 2% das janelas de calibração sinalizadas**. O programa mostra no terminal as taxas observadas na calibração e na entrada. A taxa de alerta pode variar com o tráfego. Para medir falsos positivos e detecção de incidentes, confronte os resultados de um período reservado com ocorrências confirmadas. [Precisão e revocação no scikit-learn](https://scikit-learn.org/stable/auto_examples/model_selection/plot_precision_recall.html)

## Ler os alertas

Cada linha do JSON contém o início da janela em UTC, o IP de origem, a pontuação e as métricas observadas com as medianas históricas. O modelo analisa janelas de 60 segundos por padrão e usa a contagem de conexões TCP e UDP, destinos e portas distintos, bytes de carga útil nos dois sentidos e tentativas TCP sem resposta ou rejeitadas. Os bytes de uma conexão são atribuídos à janela em que ela começou. Campos opcionais de bytes ausentes contribuem com zero. [Campos do `conn.log` no Zeek](https://docs.zeek.org/en/lts/scripts/base/protocols/conn/main.zeek.html)

No comando `detectar`, o modelo é ajustado a cada execução com os arquivos de `--base`. Quanto mais negativa a pontuação, mais incomum a janela segundo o modelo. Quando `--calibracao` é omitido, o limiar é ajustado com a própria base. Para redes com perfis diferentes, analise servidores e estações em execuções separadas, com bases correspondentes. [Documentação do Isolation Forest](https://scikit-learn.org/1.6/modules/generated/sklearn.ensemble.IsolationForest.html)

## Piloto na rede

1. Comece com um segmento. Rode o Zeek em um sensor que receba uma cópia do tráfego e analise lotes fechados de `conn.log`. Monitore a chegada dos arquivos e a latência entre o registro e o alerta. [Rotação de logs do Zeek](https://docs.zeek.org/en/lts/frameworks/logging.html#log-rotation-and-post-processing)
2. Envie os alertas JSON ao sistema de monitoramento e revise os casos com a equipe de rede. Registre a taxa de alertas por dia e use incidentes confirmados e períodos habituais rotulados para estimar precisão e revocação.
3. Versione a base de treino, a lista de métricas e o limiar. Avalie cada novo treino em um período posterior antes de trocar a versão usada no monitoramento.
