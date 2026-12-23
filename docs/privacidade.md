# Política de privacidade do APIBrasil Dev Shield

Atualizada em 23 de dezembro de 2026

O APIBrasil Dev Shield analisa projetos no seu computador com Windows, sem exigir cadastro. O aplicativo não envia código, histórico, relatórios ou estatísticas de uso à APIBrasil.

**A atualização das listas de ameaças começa ligada.** O Dev Shield baixa as listas públicas ausentes e as renova a cada 24 horas enquanto estiver aberto, inclusive na bandeja. Se você salvou uma chave válida do URLhaus, o programa também a usa para renovar essa lista. Para interromper os downloads automáticos, desmarque **Atualizar listas automaticamente a cada 24 horas** em **Fontes e ajustes** e clique em **Salvar**.

**A consulta de pacotes ao OSV começa desligada.** Para manter nomes e versões em sigilo, deixe essa opção desligada no monitor e na varredura manual. Evite também abrir as páginas públicas desses pacotes.

**A consulta de manutenção é independente e começa desligada.** Mesmo com o OSV ativo, o Dev Shield só consulta o npm ou o PyPI se você permitir em **Fontes e ajustes** e clicar em **Consultar manutenção** para o pacote escolhido. Desmarcar a opção e salvar impede novas consultas. Os comandos de terminal não usam esse serviço.

## O que o aplicativo lê

Você escolhe uma pasta para monitorar. Em **Fontes e ajustes**, pode incluir os manifestos das extensões instaladas do VS Code. Em **Escanear**, pode verificar uma pasta, uma unidade ou todas as unidades locais do PC.

O Dev Shield lê nomes, caminhos e conteúdo de arquivos de código, configurações, scripts e listas de dependências. Esses dados podem identificar pessoas, clientes ou projetos privados. O aplicativo compara endereços com listas locais sem visitar os sites encontrados.

A busca por senhas, chaves e tokens ocorre no computador. Os alertas de credenciais omitem os valores detectados. O monitor verifica se o Git ignora ou rastreia o `.env` sem abrir esse arquivo.

O comando `--check-staged` analisa em memória as alterações que você fornece, inclusive possíveis segredos. O comando não envia essas alterações pela rede nem as grava no histórico.

Fechar a janela principal mantém o monitor na bandeja do Windows. **Pausar** interrompe o monitoramento da pasta. A varredura manual é independente. Se fechar a janela **Escanear** pelo **X**, ela continua em segundo plano, inclusive com as consultas, a quarentena e o PDF que você selecionou. Para interromper a leitura, reabra **Escanear** e clique em **Cancelar**. Use **Sair** na bandeja para encerrar o aplicativo.

## Quando há comunicação com terceiros

Em **Fontes e ajustes**, marque ou desmarque **Verificar CVEs com OSV, GitHub Advisory e CISA KEV** e clique em **Salvar**. O monitor e o comando `--check` usam essa preferência nas próximas verificações. Em **Escanear**, confira a opção do OSV antes de iniciar. A escolha nessa janela vale só para a varredura manual.

| Ação | O que o serviço recebe |
| --- | --- |
| Consultar vulnerabilidades e malware | O OSV recebe o nome, a versão exata e o ecossistema de cada pacote consultado, **inclusive privado**. No reparo de dependências, recebe também a versão proposta. |
| Consultar manutenção em Investigar | O npm ou o PyPI recebe o nome do pacote, inclusive privado. O aplicativo confere a versão localmente e reutiliza os dados por até 24 horas. Uma nova consulta exige outro clique. |
| Isolar pelo painel | Após sua confirmação, o OSV recebe os dados do pacote para verificar se o mesmo alerta de malware ainda se aplica. |
| Detalhar avisos com o OSV ativo | O OSV e o GitHub recebem identificadores públicos de avisos. O aplicativo baixa do GitHub o catálogo CISA KEV e compara as vulnerabilidades no computador. |
| Baixar listas públicas | Na renovação automática ou no download manual, o aplicativo solicita as listas ao Phishunt, TweetFeed, Phishing.Database e GitHub, que hospeda as listas da Datadog. |
| Clicar em Atualizar na edição do GitHub | O GitHub recebe uma consulta à última release pública e, se houver uma versão nova, pedidos do manifesto e do EXE ou MSI. O aplicativo verifica os arquivos localmente. A edição da Microsoft Store usa o canal da loja. |
| Baixar a lista do URLhaus | O aplicativo inclui a chave que você informa em **Fontes e ajustes** no endereço HTTPS da solicitação ao URLhaus. |
| Abrir a página de um pacote | Mesmo com o OSV desligado, o navegador abre um endereço com o nome e, quando disponível, a versão do pacote. O site de destino pode ser npm, PyPI, Packagist, NuGet, pkg.go.dev ou crates.io. |

O aplicativo não envia os arquivos de código nem as credenciais detectadas a essas fontes. Os downloads de listas não enviam os endereços nem os pacotes encontrados no projeto. Você também pode importar listas de arquivos locais.

As consultas e os downloads usam HTTPS. Cada serviço pode ver o endereço IP da conexão e aplica suas próprias regras de privacidade e retenção. Desligar as consultas não apaga dados já enviados.

## Como consultar e apagar dados locais

O aplicativo usa a pasta `%LOCALAPPDATA%\APIBrasil\DevShieldData` da sua conta do Windows. Na instalação pela Microsoft Store, o Windows pode [redirecionar arquivos para a área do aplicativo](https://learn.microsoft.com/pt-br/windows/msix/desktop/desktop-to-uwp-behind-the-scenes).

- Em **Logs ao vivo**, consulte até 2.000 eventos recentes em memória. A lista se esvazia ao clicar em **Limpar logs**, trocar de pasta ou sair. O histórico e as exportações permanecem.
- **Filtros → Alertas ignorados** mostra as justificativas salvas para a pasta e permite reativar cada ocorrência. O Windows protege os arquivos `*.decisions` para sua conta. Eles são independentes do histórico. Não inclua segredos nas justificativas.
- O cache de manutenção em `maintenance` protege as datas e os identificadores usados na comparação com o registro anterior. Para descartá-lo, encerre o Dev Shield e remova essa subpasta da pasta de dados.
- Em **Histórico**, consulte horários, caminhos, pacotes, alertas e eventos do monitor e do comando `--check`. O aplicativo descarta os registros mais antigos ao ultrapassar 1.000 registros ou 128 MiB de dados compactados e protegidos. **Apagar histórico** remove os registros de todas as pastas e o painel salvo. Verificações em andamento podem gravar novos registros ao terminar.
- Em **Fontes e ajustes**, selecione **URLhaus**, apague o conteúdo do campo **Auth-Key do URLhaus** e clique em **Salvar** para remover a chave salva.
- Em **Escanear**, a geração de PDF vem marcada. O aplicativo grava o arquivo em `Relatorios` na pasta de dados.
- Em **Logs ao vivo**, **Exportar para IA** salva os eventos em um arquivo Markdown no local escolhido, sem enviá-los a uma IA.

O aplicativo salva preferências para retomar o monitoramento e usa um cache para reaproveitar análises e avisos. A proteção de dados da conta do Windows cobre a chave salva, os caminhos e detalhes do histórico, os caches e os registros de restauração.

Os caminhos da pasta monitorada e das exclusões nas preferências, os horários e contagens do histórico, as listas e os relatórios ficam sem essa proteção. Revise os relatórios antes de compartilhá-los. Eles podem revelar caminhos, nomes de projetos, pacotes privados e alertas. Para excluí-los, apague cada arquivo onde o salvou.

## Quarentena e desinstalação

A quarentena automática vem marcada em **Escanear**. Se o OSV identificar malware na versão instalada de um pacote npm, o aplicativo pode mover o pacote inteiro. O conteúdo permanece **sem criptografia** em `.devshield-quarantine` na pasta de dados ou, em outra unidade, ao lado da primeira pasta `node_modules` do projeto. Não execute nem compartilhe esses arquivos.

**Antes de apagar dados ou desinstalar**, confira **Escanear → Quarentena**. Se precisar recuperar um pacote de procedência verificada, use **Restaurar pacote** e confirme que ele voltou ao projeto. A restauração exige a mesma conta do Windows e os registros na pasta de dados, mesmo para pacotes em outra unidade.

Para remover os demais dados locais, escolha **Sair** na bandeja e exclua a pasta `DevShieldData` do aplicativo. Isso também remove preferências, listas, caches e referências salvas. A desinstalação pela Microsoft Store pode remover os dados redirecionados pelo Windows. Confira separadamente os arquivos exportados e as quarentenas fora da pasta de dados.

## Contato

Para tirar dúvidas ou solicitar acesso, correção ou exclusão de dados pessoais tratados pela APIBrasil, use o [canal do encarregado de dados da APIBrasil](https://www.apibrasil.com.br/dpo). Informe que o pedido se refere ao Dev Shield. Não envie senhas, chaves, código ou dados de clientes.
