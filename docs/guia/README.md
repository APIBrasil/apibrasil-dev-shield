# APIBrasil Dev Shield · Guia de uso

O Dev Shield monitora os projetos de uma pasta local no Windows. A **Visão geral** reúne os alertas. No menu lateral do **Painel**, selecione uma área de proteção para filtrar a lista. Todos os gerenciadores de pacotes aparecem juntos em **Dependências**.

## Instalar e usar

1. No Windows com .NET Framework 4.8 ou superior, [baixe a versão mais recente](https://github.com/APIBrasil/apibrasil-dev-shield/releases/latest). Para instalar, abra o MSI e inicie **APIBrasil Dev Shield** pelo menu Iniciar. Para usar sem instalação, abra `DevShield.exe` diretamente ou extraia o ZIP portátil e execute o programa na pasta extraída.
2. Clique em **Escolher pasta** e selecione uma pasta local com os seus projetos.
3. Em **Painel → Visão geral**, acompanhe os arquivos recentes durante a leitura inicial. Confira o rodapé para saber a hora da leitura, quais fontes estão disponíveis e se houve arquivos ignorados por erro ou limite.
4. Selecione um alerta e clique em **Mostrar no Explorador** para abrir a pasta com o arquivo selecionado. Você também pode usar o botão direito na linha ou pressionar **Ctrl+Shift+E** na lista.
5. Feche a janela para manter o monitor na bandeja. Use o menu do ícone para reabrir, pausar, retomar ou sair. Em **Fontes e ajustes**, você pode ativar a inicialização com o Windows.

O instalador é por usuário. Confira a origem e o hash do arquivo antes de executá-lo.

Na edição da Microsoft Store, use o link em **Fontes e ajustes** para ativar ou desativar o Dev Shield na inicialização do Windows. Para usar os comandos de Git e PowerShell dessa edição, mantenha o alias `APIBrasilDevShield.exe` ativo no Windows. Antes de desinstalar ou trocar de edição, confira a quarentena e guarde os relatórios necessários. Consulte a [política de privacidade](https://github.com/APIBrasil/apibrasil-dev-shield/blob/stable/docs/privacidade.md).

### Atualizar o Dev Shield

Clique em **Atualizar** ao lado de **Fontes e ajustes**. O botão consulta a versão estável mais recente no GitHub. Se houver uma versão mais nova, o Dev Shield confere a assinatura de `DevShield-update.p7m` com o certificado da APIBrasil e compara o SHA-256 do arquivo baixado com o valor assinado. Se a conferência falhar, a instalação não começa.

Conclua a varredura manual, salve os ajustes pendentes e aguarde as transferências manuais antes de atualizar. O programa fecha e reabre após a instalação. O MSI atualiza o aplicativo na sua conta do Windows. O EXE portátil é substituído no local e precisa de permissão de escrita na pasta. O guia do ZIP não é substituído. A pasta de dados, o histórico e os ajustes são mantidos.

Se a versão instalada ainda não tiver o botão, escolha **Sair** no ícone da bandeja e instale o novo MSI ou substitua o EXE pela [versão mais recente](https://github.com/APIBrasil/apibrasil-dev-shield/releases/latest). Na edição MSIX, use a Microsoft Store para atualizar o programa.

Para restaurar arquivos isolados antes da versão 0.4.0, use a versão que fez o isolamento, com a mesma conta do Windows. A quarentena de pacotes da varredura manual usa um registro separado.

### Conferir a assinatura

O `DevShield.exe` publicado no GitHub usa uma assinatura Authenticode com certificado autoassinado. O instalador MSI e o ZIP contêm esse mesmo executável. O arquivo MSI em si e as compilações locais comuns ficam sem assinatura.

O Windows pode indicar que o editor é desconhecido. Na pasta do executável, consulte a impressão digital SHA-256 do certificado no PowerShell 7.

```powershell
(Get-AuthenticodeSignature -LiteralPath .\DevShield.exe).SignerCertificate.GetCertHashString('SHA256')
```

Compare com a impressão digital da release no repositório oficial, `42DD3DAFF4F45D58D6692E5B38D952AA7B46CE1469F1D2200248DCAECA92ABCC`. Se houver divergência ou aviso de arquivo alterado, interrompa a execução. Não é preciso instalar o certificado como raiz confiável.

## Varredura manual

Abra **Escanear** pelo painel ou pelo menu da bandeja. A varredura funciona mesmo sem uma pasta monitorada. **Verificar agora** continua atualizando apenas a pasta monitorada.

1. Escolha **Pasta** para digitar o caminho local ou usar **Procurar**, **Unidade de disco** para selecionar uma unidade ou **PC completo** para incluir todas as unidades locais fixas e removíveis disponíveis na lista. A varredura ignora unidades de rede, links e junções.
2. Confira **Consultar CVEs e malware no OSV**. A opção começa com a preferência do monitor. Uma alteração nesta janela vale só para a varredura manual. O OSV recebe nome, versão e ecossistema, inclusive de pacotes privados. Com a consulta desligada, o Dev Shield usa as regras e listas locais e mantém os pacotes no lugar.
3. **Enviar malware para a quarentena automaticamente** e **Gerar relatório em PDF ao concluir** vêm marcados. Desmarque qualquer um deles se quiser.
4. Clique em **Iniciar**. Ao terminar, selecione um alerta para ver os detalhes.

### Continuar em segundo plano

Durante a varredura, o **X** oculta a janela. O Dev Shield continua trabalhando com as opções escolhidas, inclusive a quarentena e o PDF. Abra **Escanear** no painel ou na bandeja para voltar à mesma leitura.

Se a janela estiver oculta ao terminar, o Dev Shield envia um aviso pela bandeja. Clique nele para ver o resultado. Se o Windows silenciar o aviso, clique em **Escanear**. O resultado fica disponível até você fechar a janela de resultados, iniciar outra varredura ou sair do aplicativo.

Use **Cancelar** para interromper a leitura antes da quarentena e da gravação do relatório. **Sair** na bandeja encerra o programa. Se a finalização já começou, o Dev Shield aguarda as ações em andamento.

O escopo muda onde o Dev Shield procura arquivos de projeto compatíveis. A varredura não analisa todos os formatos de arquivo do Windows nem substitui um antivírus. A leitura manual usa lotes, mantém o limite de 8 MiB por arquivo de texto e indica cobertura parcial quando faltam permissões, fontes ou leituras. Uma pasta com 60 mil arquivos relevantes pode ter as relações entre arquivos divididas entre lotes. A varredura não compara a referência salva do monitor nem inclui extensões fora do destino.

### Relatório em PDF

Clique em **Abrir PDF** ao terminar. Cada execução com a opção marcada salva um arquivo em `%LOCALAPPDATA%\APIBrasil\DevShieldData\Relatorios`. O relatório agrupa os alertas em **Crítico**, **Alto** e **Revisar**. As CVEs aparecem primeiro em cada grupo. Confira os resultados da quarentena e as pendências de leitura, que incluem dependências sem versão exata para consulta. Revise nomes de pacotes e caminhos relativos antes de compartilhar o PDF.

O PDF preserva os acentos do português. Caracteres que a fonte não representa em Windows-1252 aparecem como `?`. Use os detalhes do alerta na janela para conferir esses caminhos.

### Restaurar um pacote

A quarentena automática exige um identificador de malware `MAL-` do OSV para a versão instalada. O Dev Shield confere o nome, a versão, a pasta em `node_modules` e o manifesto antes de mover o pacote npm inteiro. Uma CVE, uma URL, um aviso de uma lista local ou uma declaração em um arquivo de dependências, por si só, não autoriza o isolamento. Sem origem explícita no manifesto, a identificação depende do nome e da versão declarados.

Abra **Escanear → Quarentena**, selecione o pacote e confira a pasta original. Use **Restaurar pacote** e confirme somente se tiver verificado a procedência. A restauração exige a mesma conta do Windows, a unidade conectada, o conteúdo preservado e o destino livre. O Dev Shield recusa links, arquivos de ambiente, caminhos incompatíveis e árvores com mais de 10 mil entradas ou 128 MiB.

O pacote permanece em disco, sem criptografia, na pasta `.devshield-quarantine` da área de dados ou, em outra unidade, junto à primeira pasta `node_modules` do projeto. Não execute, compartilhe nem adicione essa pasta ao Git. O Windows protege os registros de restauração da conta na pasta de dados. Preserve esses registros até restaurar os pacotes.

## Visão geral

O **Painel** mostra o total de arquivos lidos, manifestos, versões distintas de pacotes e URLs encontradas nos arquivos. O rodapé informa o total de URLs ou nomes de pacotes distintos por lista local. Durante a primeira leitura, os números são parciais. Em novas verificações, o rodapé indica quando os resultados ainda são da leitura anterior.

Ao reabrir a pasta, o painel mostra a data, os totais e os alertas da última leitura concluída ou parcial enquanto confere as alterações. Os alertas que continuam presentes não disparam outra notificação. Se o histórico só contém dados de versões anteriores, o painel recupera os totais disponíveis. Uma leitura interrompida ou uma pré-instalação não substitui o painel salvo.

O monitor verifica novamente os caminhos e o conteúdo dos arquivos. Na mesma compilação, reaproveita análises locais completas, sem achados e com conteúdo idêntico. Reavalia as listas, a política de equipe, a referência aprovada e as fontes de vulnerabilidades quando habilitadas. A pré-instalação faz uma leitura independente.

Use **Cobertura por área** para consultar todas as áreas de proteção. Clique em uma delas para investigar os alertas. Um arquivo pode participar de várias verificações. As contagens de cada área não devem ser somadas para calcular o total de arquivos. O filtro de nível altera a lista sem mudar os totais da pasta.

### Buscar, agrupar e comparar

Na área aberta, **Ctrl+F** pesquisa projeto, arquivo, motivo, pacote, versão e CVE. Para buscar em todas as áreas, abra a **Visão geral**. O nível de gravidade e o filtro de CVEs podem ser combinados com a busca e com **Filtros → Origem**. O painel distingue projeto, cache, biblioteca, teste e exemplo pelo caminho. Uma ocorrência no cache mantém a gravidade original.

Em **Filtros**, agrupe os resultados por projeto ou por vulnerabilidade e pacote. Selecione um grupo para ver a contagem e abrir as ocorrências. Use **Sair do grupo** antes de escolher outro agrupamento. O painel usa o manifesto ou repositório mais próximo que identificou. Quando falta essa informação, usa a primeira pasta do caminho ou a raiz monitorada.

**Comparar verificações** mostra alertas novos, persistentes e ausentes, inclusive os que você ocultou. **Somente novos** filtra a lista da área. A comparação depende de uma leitura completa anterior da mesma pasta, com a mesma compilação, fontes, política e exclusões. Fica indisponível nas prévias, nas leituras incompletas, quando há versões sem resolução ou quando faltam respostas das fontes. Uma ausência indica apenas que o alerta deixou de aparecer.

### Investigar uma ocorrência ou um pacote

Clique em **Investigar** ou pressione **Ctrl+I** para conferir origem, evidência, risco e orientação. Selecione **Escolher pacote** para examinar outra dependência, inclusive quando a leitura não gerou alertas. **Reparar** pede confirmação antes de alterar uma declaração compatível ou o arquivo `.gitignore`. Para um pacote npm instalado com alerta de malware, **Isolar pacote** exige sua confirmação, nova consulta ao OSV e conferência do conteúdo antes de movê-lo.

A manutenção usa primeiro dados locais ou de consultas anteriores. Para consultar um registro público, marque **Permitir consultas de manutenção no npm e no PyPI** em **Fontes e ajustes** e salve. Em **Investigar**, confira a seleção e clique em **Consultar manutenção**. O registro recebe o nome do pacote, inclusive se for privado. O Dev Shield verifica a versão no computador. A permissão é separada da consulta ao OSV e da renovação das listas.

A resposta vale por 24 horas. Depois disso, o Dev Shield aguarda outro clique. Se o registro falhar, confira a data dos dados anteriores. O aplicativo informa versões obsoletas ou retiradas quando o registro oferece esses dados. Dois anos sem publicação ou uma mudança de todos os mantenedores entre duas consultas válidas merecem revisão. Nenhum desses sinais comprova abandono ou comprometimento.

### Limpar alertas do painel

Clique em **Limpar**, ao lado de **Ver detalhes**, para retirar do painel todos os alertas da área aberta, inclusive os que ficaram fora do filtro. Na **Visão geral**, o botão limpa todas as áreas. Se um alerta aparece em **Git** e **Credenciais**, ele sai das duas listas.

O Dev Shield atualiza os contadores e preserva os arquivos, os logs e o histórico. Use **Desfazer limpeza** ou **Ctrl+Z** fora do campo de busca para restaurar a última limpeza da leitura atual. Ao trocar de pasta ou iniciar outra leitura, o desfazer expira. Os problemas que persistirem voltarão na próxima verificação.

Para silenciar uma ocorrência entre leituras, clique com o botão direito em **Ignorar** ou **Falso positivo** e informe o motivo. O Windows protege a justificativa para sua conta. Em **Filtros → Alertas ignorados**, consulte e reative as decisões daquela pasta. Mudanças na gravidade ou evidência podem reativar o alerta automaticamente, inclusive uma edição em outra parte do arquivo. A decisão vale para o painel e a bandeja. O histórico, os relatórios e os códigos de saída do terminal preservam os achados.

### Desempenho e cobertura

Em **Fontes e ajustes → Desempenho e exclusões**, ajuste de 1 a 8 leituras simultâneas e indique pastas a ignorar. Clique em **Aplicar** e depois em **Salvar**. O monitor e a varredura manual compartilham os recursos e respeitam as exclusões. Os comandos de terminal continuam verificando o destino solicitado.

O **Modo econômico** reduz a concorrência e faz pausas ao atingir as metas de CPU e memória. O processo pode ultrapassá-las temporariamente. A duração e a velocidade aparecem durante a leitura. A estimativa usa uma leitura completa comparável da mesma sessão e pode variar com as mudanças na pasta. O rodapé distingue a espera pela rede. Abra **Cobertura** para conferir falhas, fontes e pastas excluídas.

### Localizar um arquivo

Selecione uma linha de **Alertas da pasta** ou de uma área de proteção. Use **Ver detalhes** para ler e copiar o alerta completo. Para localizar o arquivo, clique em **Mostrar no Explorador** ao lado do caminho ou no menu do botão direito.

O Explorador seleciona o arquivo sem executar o conteúdo. Se ele tiver sido removido, estiver inacessível ou o caminho passar por um link ou junção, a ação pode ficar indisponível. O atalho aceita caminhos de até 259 caracteres, incluindo a pasta monitorada. Clique em **Verificar agora** para atualizar a lista.

| Atalho na lista de alertas | Resultado |
| --- | --- |
| **Ctrl+Shift+E** | Mostra o arquivo no Explorador do Windows. |
| **Enter** | Abre os detalhes do alerta e o caminho relativo completo. |
| **Esc** | Limpa a busca ou os filtros da área atual. Se a cobertura estiver aberta, volta aos alertas. |
| **Ctrl+C** | Copia o alerta e o caminho. |
| **Ctrl+Enter** | Abre a página do pacote no registro público, quando disponível. |
| **Ctrl+Shift+C** | Copia o endereço da página do pacote. |

## Histórico local

Abra **Histórico** com **Ctrl+H**, pela aba ou pelo menu da bandeja. Escolha uma pasta ou **Todas as pastas**, selecione a verificação pela data e use **Buscar** na seção desejada. Clique em **Atualizar** para incluir verificações que terminaram com a tela aberta.

No **Histórico** e em **Logs ao vivo**, pressione **Ctrl+F** para buscar. No campo de busca, **Enter** seleciona o primeiro resultado e **Esc** limpa o texto. Para ler e copiar o registro completo, pressione **Enter** na linha selecionada.

- **Logs** mostra os eventos daquela verificação na ordem em que ocorreram. Pausas e retomadas também aparecem na lista de registros do monitor.
- **Arquivos** inclui os arquivos analisados sem alertas. Em verificações de alterações, a lista representa o estado da pasta após a atualização. Selecione um arquivo e clique em **Ver detalhes** para conferir quando foi lido pela última vez. Os logs indicam o que foi relido.
- **Pacotes** reúne as versões distintas e mostra o primeiro arquivo associado a cada uma.
- **Alertas** permite consultar os achados daquela época, mesmo se o arquivo já tiver sido corrigido ou removido.

O registro está disponível a partir da versão 0.3.0 e inclui o monitor e o comando `--check`. O histórico não recupera sessões anteriores à atualização nem dispensa novas leituras. O conteúdo enviado por `--check-staged` fica fora do banco.

O Dev Shield usa o SQLite do Windows (`winsqlite3.dll`) em `%LOCALAPPDATA%\APIBrasil\DevShieldData\history.sqlite3`. A proteção de dados da conta do Windows cobre os caminhos e os detalhes dos registros. Horários de início, tipos, estados, contagens e identificadores de pasta ficam disponíveis no banco. O histórico não guarda cópias dos arquivos nem envia os registros pela rede. Se o banco estiver indisponível, a análise continua.

O banco mantém até 1.000 registros de verificações e eventos do monitor ou 128 MiB de dados compactados e protegidos. Ao atingir um dos limites, descarta os mais antigos. O arquivo do SQLite pode ocupar mais espaço e reutilizar páginas liberadas. **Apagar histórico** pede confirmação e remove os registros salvos de todas as pastas. Os logs ao vivo, as exportações, as preferências e as referências são preservados. A limpeza também remove o painel salvo. Verificações em andamento entram no histórico ao terminar.

O arquivo local `analysis-*.dat` mantém até 32 MiB por pasta para reaproveitar análises. O Windows protege esse cache com a conta atual. Os endereços usados na comparação de URLs são recuperados do próprio texto após conferir o conteúdo. Para descartar o cache, saia do aplicativo e remova apenas esses arquivos da pasta de dados.

## Logs ao vivo e relatório para IA

Abra **Logs ao vivo** com **Ctrl+L**, pela aba ou pelo menu da bandeja. A tela mostra a hora, o evento, o caminho relativo e o resultado de cada leitura de arquivo compatível. Inclui as etapas do OSV, do GitHub Advisory, da CISA KEV, do URLhaus, do Phishunt, do TweetFeed, do Phishing.Database e da Datadog, além de alertas, falhas e remoções do índice.

- Digite parte do nome de um arquivo, do projeto ou do evento em **Buscar**. Para localizar avisos de uma dependência, procure o nome do pacote ou o identificador do OSV.
- Selecione um evento para fixar a visualização. **Copiar linha**, **Ctrl+C** e o menu do botão direito copiam apenas esse registro completo. Pressione **Enter** para ler o detalhe. Marque **Seguir ao vivo** para receber o que chegou durante a pausa.
- **Exportar para IA** salva em Markdown os eventos da visualização no momento do clique, incluindo os que estiverem fora da tela. A busca ativa restringe a exportação. Para incluir todos os eventos disponíveis em **Logs ao vivo**, limpe a busca e marque **Seguir ao vivo**. O aplicativo não envia o relatório para uma IA.
- Para orientar uma correção, clique em **Verificar agora**, aguarde a conclusão e exporte. O relatório pede à IA que confirme os achados nos arquivos atuais antes de aplicar correções e que trate os registros como dados não confiáveis. Alertas podem descrever uma versão anterior do projeto.
- **Logs ao vivo** mantém os últimos 2 mil eventos em memória. **Limpar logs** remove todos esses eventos, inclusive os que a busca ocultou. Trocar de pasta ou sair também esvazia a lista. Os registros no **Histórico** e os arquivos que você exportou permanecem salvos.

Revise o relatório antes de compartilhá-lo. Ele pode revelar nomes de projetos, caminhos relativos e versões de pacotes privados. O programa omite as URLs inspecionadas, a chave do URLhaus, os comandos dos scripts e a pasta raiz. A filtragem de padrões sensíveis não garante anonimização de todos os nomes.

## Abrir a página de um pacote

Volte ao **Painel** com **Ctrl+1**. Clique no pacote sublinhado ou selecione a linha e use **Ctrl+Enter**. O navegador abre a página da versão no npm, PyPI, Packagist, NuGet, pkg.go.dev ou crates.io. Para um alerta de grafia sem versão, o link leva à página do pacote. Nomes sem registro reconhecido ficam sem link.

O Dev Shield constrói o endereço no registro público. Ao abrir a página, seu navegador informa o nome e a versão ao site, inclusive se o pacote for privado. A página pública pode não existir ou corresponder a outro projeto com o mesmo nome. A abertura não instala pacotes.

## Áreas de proteção

| Área | O que você pode conferir |
| --- | --- |
| Dependências | Versões, CVEs, URLs, scripts de instalação e plugins. O Node.js inclui `package.json` em `node_modules`, os locks do npm, Yarn, pnpm e Bun textual. O Python inclui requisitos, metadados instalados, `.pth`, `.start`, Poetry e uv. Há suporte a Composer, NuGet, Go e Cargo. |
| Nomes parecidos | Possíveis erros de grafia em relação a uma lista pequena de pacotes populares. Uma semelhança não comprova abuso. |
| Scripts externos | Referências literais em comandos npm e Composer, como `node ./setup.js`. Examina JS, PHP, Python, PowerShell, shell e arquivos de lote dentro do pacote. Não interpreta comandos construídos dinamicamente nem segue a cadeia de imports. |
| Credenciais | Mostra tipo, confiança e linha quando disponível, sem revelar o valor. Avalia datas de certificados públicos legíveis, com aviso a até 30 dias do vencimento. Identifica possíveis contêineres `.pfx` e `.p12` pela extensão, sem importar chaves nem validar a cadeia. O monitor não abre arquivos cujo nome começa com `.env`. |
| Agentes de IA e MCP | Instruções de projeto, tarefas, hooks e servidores MCP. Compara comandos, origens, permissões e execução automática dos servidores e tarefas presentes em duas leituras da pasta. |
| Git | Workflows do GitHub Actions, regras do `.gitignore` para `.env`, hooks e configurações locais. A referência aprovada também permite conferir mudanças em `.git/config`. |
| Extensões VS Code | Recomendações, ativação na inicialização e scripts suspeitos nos manifestos. A leitura adicional de `%USERPROFILE%\.vscode\extensions` fica desligada até ser solicitada em **Fontes e ajustes**. Não examina todo o código das extensões. |
| Docker | Indícios de privilégios, acesso ao host e cópia de arquivos sensíveis. No Compose, relaciona as portas à imagem e ao serviço, distingue publicações locais e amplas e sinaliza configurações indeterminadas. Não testa conexões nem expande todas as variáveis ou aliases. |

O monitor examina o conteúdo sem executar o projeto ou navegar até as URLs encontradas. As verificações são parciais e podem gerar falsos positivos. Os leitores de dependências reconhecem formatos específicos e não substituem a resolução do gerenciador. Os avisos de download com execução, decodificação com execução dinâmica ou possível envio de credenciais exigem revisão.

**Crítico** inclui URLs do URLhaus, registros de malware do OSV e da Datadog, CVEs do catálogo CISA KEV e vulnerabilidades de gravidade crítica ou com CVSS a partir de 9,0. **Alto** inclui combinações suspeitas e vulnerabilidades de gravidade alta ou com CVSS a partir de 7,0. **Revisar** inclui os demais avisos de vulnerabilidade, Phishunt, TweetFeed, Phishing.Database e código de inicialização que merece conferência. Um registro de URL pode ser histórico.

### Como o detector identifica uma credencial

O detector reconhece JWTs compactos de três partes e padrões de AWS, GitHub, GitLab, Google, OpenAI, Anthropic, Stripe, Slack, npm, PyPI, Supabase, SendGrid e Hugging Face, inclusive fora de campos sensíveis. A análise é local. Ela não verifica a assinatura do JWT nem consulta o serviço para saber se a chave está ativa.

Em campos como `token`, `password`, `client_secret` e `APIBRASIL_TOKEN`, o detector também avalia a variedade de caracteres e a distribuição de letras, números e símbolos do valor. Referências como `process.env.API_TOKEN` e rótulos como `'refresh_token'` são ignorados. Senhas simples e formatos desconhecidos podem passar despercebidos. Se confirmar uma exposição, revogue a credencial e substitua o valor no projeto.

## Fontes e privacidade

A renovação das listas começa ligada. As consultas de pacotes ao OSV começam desligadas. O programa mantém a configuração, o histórico e as listas locais em `%LOCALAPPDATA%\APIBrasil\DevShieldData`. Referências já aprovadas usam a proteção de dados do Windows para o usuário atual e contêm caminhos relativos e resumos dos arquivos.

### CVEs no scanner

Em **Fontes e ajustes**, marque **Verificar CVEs com OSV, GitHub Advisory e CISA KEV** e salve. Essa é a opção que antes se chamava **Consultar versões de pacotes no OSV**. A preferência anterior é mantida. O monitor e o comando `--check` usam as três fontes sem exigir chaves.

1. O [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) recebe o ecossistema, nome e versão exata das dependências, inclusive de pacotes privados. Mantenha a opção desligada se esses dados forem confidenciais. Os caminhos e o conteúdo dos arquivos ficam no computador. O scanner usa os [detalhes dos avisos](https://google.github.io/osv.dev/get-v1-vulns/) para identificar CVEs, aliases e faixas corrigidas. Também preserva os [registros MAL da OpenSSF](https://openssf.org/blog/2026/05/20/detecting-malicious-packages-using-the-osv-api/).
2. Quando há um código GHSA, a [API do GitHub Advisory Database](https://docs.github.com/en/rest/security-advisories/global-advisories) recebe só esse identificador público. A consulta complementa os dados do OSV. Um aviso ausente da busca inicial do OSV pode ficar fora da análise.
3. O scanner baixa o [catálogo KEV da CISA](https://github.com/cisagov/kev-data) pelo GitHub e cruza localmente os códigos CVE. A marca **CISA KEV** indica exploração conhecida da vulnerabilidade. Ela não comprova que houve um ataque ao projeto.

Na **Visão geral**, o gráfico mostra os alertas da pasta. Clique em **Críticos**, **Altos** ou **Revisar** para filtrar a lista. O botão **CVEs** aparece quando há uma correspondência. Repita o clique para remover cada filtro. Os números do gráfico permanecem os da pasta inteira.

Em **Painel → Dependências** ou **Visão geral**, selecione a linha para ver pacote, versão identificada, fontes, tipo da falha em português, CVSS e correção quando disponíveis. A versão pode vir de um manifesto ou lock, sem comprovar a instalação. O scanner reúne identificadores equivalentes por arquivo e versão. A nota usa dados publicados e pode ser calculada a partir de vetores base [CVSS 3.0](https://www.first.org/cvss/v3.0/specification-document) e [3.1](https://www.first.org/cvss/v3.1/specification-document). O detalhamento usa categorias locais, sem traduzir livremente o texto da fonte.

A busca por versão fica em `osv-*.cache` por até cinco minutos. Os avisos e o catálogo em `advisories` são renovados após 24 horas, na próxima consulta aplicável. O Windows protege os arquivos para a conta atual. As verificações periódicas reutilizam esses dados e tentam atualizar as entradas pendentes. O GitHub [limita as consultas anônimas](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api). Se faltar uma resposta ou o tempo de consulta acabar, veja **cobertura parcial** no rodapé. O scanner mantém os IDs disponíveis e indica quando usou dados de uma consulta anterior.

#### Reparar dependência

O botão aparece no mesmo painel quando há uma versão corrigida em comum para os avisos do pacote e o arquivo permite o reparo. Confira o arquivo e as duas versões na confirmação. Antes de gravar, o Dev Shield consulta o OSV e relê a lista local da Datadog para o ecossistema, se houver. O Dev Shield interrompe o reparo se uma fonte falhar, se a Datadog indicar a versão atual ou a proposta, se o OSV apontar um aviso na versão proposta ou se o arquivo mudar.

A edição cobre declarações diretas com versões numéricas fixas em `package.json`, `composer.json` e requisitos Python compatíveis. Locks, links, versões ambíguas e dependências indiretas exigem revisão manual. O scanner verifica o arquivo novamente depois da edição. Instale as dependências e teste a compatibilidade no projeto. O botão não executa instaladores, scripts ou comandos Git.

### Atualizar as listas de URLs e pacotes

Em **Fontes e ajustes → Listas de URLs e pacotes**, a opção **Atualizar listas automaticamente a cada 24 horas** vem marcada. O Dev Shield baixa as cinco listas públicas ausentes e, com uma chave válida salva, o URLhaus. O prazo conta separadamente a partir do último download válido de cada fonte. A renovação funciona na bandeja e retoma ao reabrir o aplicativo se o prazo venceu. O monitor e o comando `--check` usam as listas locais mesmo com o OSV desligado. A linha de comando não inicia a renovação.

![Seis listas disponíveis em Fontes e ajustes, com Datadog npm selecionada e as opções Importar JSON e Baixar sem chave](../media/listas-locais.png)

| Fonte | O que a lista contém | Como atualizar |
| --- | --- | --- |
| [Phishunt](https://phishunt.io/) | URLs suspeitas de phishing | **Baixar sem chave** ou **Importar TXT** |
| [TweetFeed](https://tweetfeed.live/blocklists/) | Lista completa de URLs relatadas pela comunidade nos últimos 30 dias | **Baixar sem chave** ou **Importar TXT** |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database#file-sources) | URLs de phishing marcadas como ativas | **Baixar sem chave** ou **Importar TXT** |
| [Datadog npm](https://github.com/DataDog/malicious-software-packages-dataset#usage) | Pacotes npm maliciosos ou com versões comprometidas | **Baixar sem chave** ou **Importar JSON** |
| [Datadog PyPI](https://github.com/DataDog/malicious-software-packages-dataset#usage) | Pacotes Python maliciosos ou com versões comprometidas | **Baixar sem chave** ou **Importar JSON** |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Exportação de URLs dos últimos 30 dias | **Baixar com chave** ou **Importar TXT ou CSV** |

Use um TXT com uma URL HTTP ou HTTPS por linha. O Dev Shield ignora linhas vazias e comentários iniciados por `#`. O URLhaus também aceita o CSV da API comunitária. Cada lista de URLs aceita até 128 MiB e 500 mil endereços distintos. No Phishing.Database, o scanner ignora endereços com delimitadores incompatíveis, sem comparar trechos. Consulte a contagem de linhas ignoradas em **Logs ao vivo**.

A Datadog publica um `manifest.json` para cada ecossistema. O Dev Shield baixa apenas esses arquivos de até 8 MiB, sem baixar pacotes ou enviar a lista de dependências. Para importar, selecione o ecossistema correto. Cada nome no JSON aponta para `null` se todas as versões forem maliciosas ou para uma lista de versões comprometidas, como `{"exemplo":["1.2.3"]}`.

O scanner compara versões exatas. No PyPI, reconhece grafias equivalentes de nomes e [versões](https://packaging.python.org/en/latest/specifications/version-specifiers/#normalization), como `1.0` e `1.0.0`. Se uma versão aparecer na lista, gera um alerta **Crítico**. Um registro MAL do OSV para a mesma versão reúne as duas fontes no alerta. A lista local sozinha não autoriza quarentena. A ausência de um pacote na lista não garante que ele seja seguro.

Somente o URLhaus exige uma [Auth-Key da abuse.ch](https://auth.abuse.ch/) para baixar a lista. O programa inclui a chave no caminho da requisição HTTPS ao URLhaus. Evite compartilhar registros de rede. Clique em **Salvar** para proteger a chave com a conta do Windows. Para esquecê-la, selecione **URLhaus**, apague a chave e salve.

O Dev Shield preserva listas importadas, arquivos modificados fora do aplicativo e listas antigas sem registro de origem. Para autorizar a renovação de uma delas, baixe a lista manualmente uma vez. Cada download válido registra a data e o SHA-256 em um arquivo `.downloaded`. Desmarcar a opção e clicar em **Salvar** interrompe as renovações automáticas.

Aguarde pelo menos cinco minutos entre tentativas na mesma fonte. Fechar os ajustes mantém as transferências em segundo plano. Acompanhe o resultado no rodapé e em **Logs ao vivo**. O monitor reavalia a pasta quando estiver livre e ativo. Se uma atualização falhar, a lista anterior permanece disponível. **Sair** cancela operações pendentes.

O programa compara localmente o endereço completo, inclusive parâmetros, sem enviar as URLs dos projetos nem visitar os links. Uma correspondência no Phishunt, no TweetFeed ou no Phishing.Database pede **Revisar**. Confirme a origem do link mesmo quando várias fontes o citarem. Se o URLhaus também citar a URL, prevalece **Crítico**. O Dev Shield reúne as fontes em um único alerta por URL, arquivo e pacote.

O rodapé indica listas desatualizadas após 24 horas. A data em **Logs ao vivo** corresponde à alteração do arquivo local e pode diferir da publicação. Para deixar de usar uma fonte, desligue e salve a renovação automática antes de sair do aplicativo. Mova o arquivo correspondente (`phishunt.txt`, `tweetfeed.txt`, `phishing-database.txt`, `datadog-npm.json`, `datadog-pypi.json` ou `urlhaus.csv`) para fora da pasta de dados. Reabra o Dev Shield. Reativar a renovação permite baixar novamente as listas ausentes.

## Pré-instalação e Git

Para verificar um projeto antes da instalação, use `--check` no terminal. Execute o exemplo de PowerShell na raiz do projeto e aponte para uma cópia confiável do Dev Shield.

```powershell
$shield = 'C:\Ferramentas\DevShield.exe'
$check = Start-Process $shield -ArgumentList '--check', ('"' + $PWD.Path + '"') -WindowStyle Hidden -Wait -PassThru
if ($check.ExitCode -ne 0) { throw "Revise o projeto no Dev Shield. Código $($check.ExitCode)." }
npm ci --ignore-scripts
```

O código 0 indica que as verificações disponíveis não impediram a instalação. O código 1 indica um alerta, inclusive de nível **Revisar** quando a leitura está completa. O código 2 indica que não foi possível concluir, faltou um manifesto ou houve referências sem versão exata. Somente 0 libera o comando. A análise aproveita versões de locks vizinhos compatíveis para faixas simples de npm e Composer. Outros formatos podem deixar versões pendentes. O comando não baixa dependências, não valida o conteúdo de pacotes ainda ausentes nem impede mudanças após a análise. O exemplo usa [npm ci com scripts desativados](https://docs.npmjs.com/cli/v11/commands/npm-ci/), o que pode exigir ajustes em alguns projetos.

Para o Git, combine estas linhas com o hook `pre-commit` existente em Bash. Preserve as outras verificações do projeto.

```bash
set -o pipefail
git diff --cached --no-ext-diff --no-textconv --no-color -U0 | 'C:/Ferramentas/DevShield.exe' --check-staged || exit 1
```

O Git fornece as alterações pela entrada padrão. Elas podem incluir conteúdo de `.env`. Um possível segredo novo ou inclusão de arquivo de ambiente retorna 1. O código 2 indica diff incompleto ou incompatível, incluindo binários, texto inválido, mais de 8 MiB ou linhas acima de 64 Ki caracteres. A checagem cobre adições no diff, sem analisar o histórico. A interface não instala hooks nem intercepta comandos do terminal.

## Git e GitHub Actions

Em **Painel → Git**, selecione um alerta para consultar o arquivo e a orientação. O monitor lê localmente os arquivos YAML em `.github/workflows` e reconhece também a convenção `.workflows`. Procura indícios de cópia e envio de arquivos, exposição de segredos, execução de conteúdo remoto, injeção em comandos, permissões excessivas, mineração e aprovações automáticas. Os achados de credenciais aparecem também em **Credenciais** e contam uma vez na visão geral.

A análise estática não executa etapas nem expande todas as expressões ou formas de YAML. O monitor destaca a primeira ocorrência de cada tipo por arquivo. Examine a linha e o contexto antes de decidir se a automação é indevida. Consulte as [orientações de segurança do GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use).

### Reparar a regra do .env

1. Selecione o alerta de arquivo `.env` sem proteção e clique em **Reparar .gitignore**.
2. Confira a mudança e confirme. O Dev Shield cria ou complementa o `.gitignore` da mesma pasta com a regra `/.env`. Preserva as linhas anteriores e confere a pasta novamente. Aceita arquivos UTF-8 de até 1 MiB e recusa links ou destinos ambíguos.
3. Se o arquivo já estiver no índice, o alerta continua. O botão não muda o índice, os commits nem o conteúdo do `.env`. Revise o rastreamento antes de publicar e substitua as credenciais que tenham sido expostas. A [documentação do Git](https://git-scm.com/docs/gitignore) explica o efeito das regras em arquivos rastreados.

A verificação usa somente o nome exato `.env` e as regras do projeto. Com o Git for Windows disponível em `Program Files\Git\cmd`, consulta o índice local de até 64 MiB e as regras compartilhadas. Regras pessoais e `.git/info/exclude` não protegem os demais colaboradores. Se o índice não puder ser consultado, o monitor reconhece formas comuns de exclusão e sinaliza dúvidas para revisão. Monitore a raiz do repositório ou uma pasta que a contenha para incluir as regras herdadas.

## Configurações de versões anteriores

As referências já aprovadas e as políticas de pacotes já configuradas continuam em uso. Os alertas aparecem na **Visão geral**. A partir da versão 0.4.1, o painel não oferece ações para substituir referências, alterar a política ou reunir relatórios de equipe.

## Limites importantes

O Windows pode entregar o evento depois da execução de um script. A ausência de alertas não comprova que o projeto é seguro.

O Dev Shield acompanha uma raiz local por vez. Refaz a leitura ao retomar, após perda de eventos e a cada 15 minutos. Ignora links simbólicos, junções, caches do Python e a maior parte do controle de versão. Lê até 8 MiB por texto, 60 mil arquivos relevantes e 350 mil diretórios. As regras de código e configurações de projeto cobrem até 1 milhão de caracteres por arquivo. A lista dá acesso a todos os alertas da leitura. Use uma pasta menor se atingir os limites de cobertura. Ambientes globais e ambientes virtuais fora da raiz ficam de fora.

## Testar sem baixar malware

Crie uma pasta temporária vazia. Salve nela um arquivo `package.json` com o conteúdo `{"homepage":"https://devshield.invalid/teste"}`. Crie fora da pasta um TXT com apenas `https://devshield.invalid/teste` e escolha a pasta temporária em uma instalação de teste. Em **Fontes e ajustes**, importe o mesmo TXT em **Phishunt** e **TweetFeed**. Espere um único alerta de nível **Revisar** com as duas fontes. Altere o endereço no manifesto e aguarde a saída do alerta. A importação substitui a lista anterior da fonte escolhida.

## Compilar e verificar

No Windows com PowerShell 5.1 ou 7 e .NET Framework 4.8, execute `.\build.ps1`. O script compila com avisos tratados como erros, roda os testes locais e gera o executável, o MSI e o ZIP portátil em `dist`. Cada empacotamento incrementa o último número da maior versão entre `VERSION` e os instaladores locais. O script preserva os MSI anteriores e registra a versão em `VERSION` depois de validar o instalador e o ZIP.

Para compilar e testar sem gerar o instalador nem avançar a versão, use `.\build.ps1 -SkipMsi`. Não há restauração de pacotes de terceiros. Para testar opcionalmente a conectividade usando apenas o exemplo público do OSV, execute `.\obj\Tests.exe --osv-public-example`. Para validar as três fontes de CVEs com o exemplo público `lodash@4.17.20`, execute `.\obj\Tests.exe --public-cve`. Para testar os downloads em arquivos temporários, use `.\obj\Tests.exe --public-url-lists` para as três listas de URLs sem chave e `.\obj\Tests.exe --public-package-lists` para os dois manifestos da Datadog.

A verificação do MSI inspeciona as tabelas, extrai os arquivos em uma pasta temporária e compara os hashes. Para testar o ciclo completo em uma conta Windows descartável, instale o MSI, abra pelo menu Iniciar, monitore uma pasta de teste, saia pela bandeja e desinstale em **Configurações → Aplicativos**. Confira a remoção do executável e do atalho e a preservação do projeto.

## Desinstalar

Escolha **Sair** na bandeja. Remova **APIBrasil Dev Shield** em **Configurações → Aplicativos**. O histórico, o cache, as preferências, as listas e as referências permanecem no computador.

## Licença

O código e as regras próprias usam a licença Apache-2.0. Consulte o arquivo `LICENSE` que acompanha o programa. Nenhuma base de terceiros acompanha o instalador. O [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE) usa a licença MIT. Os manifestos de pacotes vêm do [Malicious Software Packages Dataset, da Datadog Security Labs](https://github.com/DataDog/malicious-software-packages-dataset#license), sob Apache-2.0. Os dados do [Phishunt](https://phishunt.io/tos/) e do [TweetFeed](https://tweetfeed.live/tos/) têm licença CC0 1.0. Os dados da [GitHub Advisory Database](https://github.com/github/advisory-database) são oferecidos sob [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). O Dev Shield combina os campos dos avisos com [CISA KEV](https://github.com/cisagov/kev-data) e apresenta categorias locais. Consulte as [licenças das fontes do OSV](https://google.github.io/osv.dev/data/) e os [termos da abuse.ch](https://abuse.ch/terms-of-use/). O uso comercial da API da abuse.ch pode exigir assinatura.

Os logotipos e o nome APIBrasil identificam a marca. A licença do código não concede direitos sobre a marca. Ao criar uma distribuição com outra identidade, substitua os PNGs em `assets` antes de compilar.
