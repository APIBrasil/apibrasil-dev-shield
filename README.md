# APIBrasil Dev Shield

Monitor de pastas para projetos Node.js e Python no Windows. A versão 0.1.0 acompanha alterações e exibe alertas sem modificar os projetos.

## Instalar e usar

1. No Windows com .NET Framework 4.8 ou superior, abra `APIBrasil-Dev-Shield-0.1.0.msi` e inicie **APIBrasil Dev Shield** pelo menu Iniciar. Para usar sem instalação, execute `DevShield.exe`.
2. Clique em **Escolher pasta** e selecione uma pasta local com os seus projetos.
3. Aguarde a leitura inicial. Confira o rodapé para saber a hora da leitura, quais fontes estão disponíveis e se houve arquivos ignorados por erro ou limite.
4. Selecione um alerta para ler a orientação. Pressione Enter ou dê dois cliques para ver o caminho completo relativo à pasta escolhida.
5. Feche a janela para manter o monitor na bandeja. Use o menu do ícone para reabrir, pausar, retomar ou sair. Em **Fontes e ajustes**, você pode ativar a inicialização com o Windows.

O instalador é por usuário. A versão local não tem assinatura de editor. Confira a origem e o hash do arquivo antes de executá-lo.

## O que o monitor verifica

| Entrada | Análise |
| --- | --- |
| `package.json`, inclusive em `node_modules` | Dependências, scripts de instalação embutidos e URLs literais |
| `package-lock.json` e `npm-shrinkwrap.json` | Versões resolvidas e URLs de dependências, inclusive transitivas |
| `requirements.txt` e variantes | Requisitos com versão exata e URLs |
| `*.dist-info/METADATA` | Nome e versão de pacotes Python instalados na pasta |
| `.pth` e `.start` de inicialização | Indícios de execução automática. Há usos legítimos |

Os sinais locais incluem combinação de download com execução, decodificação com execução dinâmica e possíveis envios de credenciais. O programa examina o texto sem executar o projeto, seguir links da internet ou abrir o conteúdo de arquivos `.env`. Scripts externos referenciados nos manifestos ficam fora desta análise.

**Crítico** indica URL presente na lista local ou pacote com registro de malware no OSV. **Alto** sinaliza uma combinação suspeita. **Revisar** indica vulnerabilidade conhecida ou código de inicialização que merece conferência. O nível representa a triagem do monitor, sem atribuir uma pontuação CVSS. Um registro de URL pode ser histórico.

## Fontes e privacidade

As consultas de rede começam desligadas. O programa mantém a configuração e a lista local em `%LOCALAPPDATA%\APIBrasil\DevShieldData`. Os resultados ficam na memória enquanto o monitor está aberto.

- **OSV**. Ao habilitar a consulta, você permite enviar a `api.osv.dev` o ecossistema, nome e versão exata de cada dependência identificada, inclusive de pacotes privados. Não habilite essa opção se esses nomes forem confidenciais. Os caminhos e conteúdos dos arquivos permanecem locais. A [API em lote](https://google.github.io/osv.dev/post-v1-querybatch/) inclui [registros MAL da OpenSSF](https://openssf.org/blog/2026/05/20/detecting-malicious-packages-using-the-osv-api/). O cache dura até cinco minutos.
- **URLhaus**. Escolha **Importar lista** para carregar um TXT com uma URL por linha ou um CSV da [API comunitária](https://urlhaus.abuse.ch/api/). Para atualizar pela rede, obtenha sua chave no [portal da abuse.ch](https://auth.abuse.ch/), preencha o campo e clique em **Baixar com chave**. Use **Salvar** para guardar a chave protegida pelo Windows para o usuário atual. Deixe o campo vazio e salve para esquecer a chave.
- O download manual usa a exportação recente de 30 dias. A chave integra o caminho da requisição HTTPS conforme o formato do serviço. Não compartilhe registros de rede. Aguarde ao menos cinco minutos entre downloads. O aplicativo compara os endereços por igualdade exata, incluindo parâmetros, sem navegar até eles. O aviso de lista desatualizada considera a data de modificação do arquivo local, após 24 horas. Essa data pode diferir da data de publicação do feed.

## Limites importantes

O Windows pode entregar o evento **depois** de um script de instalação já ter rodado. O monitor não intercepta comandos, não põe arquivos em quarentena e não substitui a proteção do sistema. A ausência de avisos não comprova que um pacote é seguro.

O programa acompanha uma raiz local por vez, agrupa alterações e refaz a leitura completa ao retomar, ao detectar perda de eventos e a cada 15 minutos. Ignora links simbólicos, junções e diretórios de controle de versão e cache do Python. A leitura usa limites de 8 MiB por arquivo, 60 mil arquivos relevantes e 350 mil diretórios. A lista exibe até 2 mil alertas por filtro. Use uma pasta menor se atingir os limites. Ambientes globais e ambientes virtuais fora da raiz não são verificados. O monitor não interpreta os lockfiles de Yarn, pnpm, Poetry ou uv diretamente.

## Testar sem baixar malware

Crie uma pasta temporária vazia. Salve nela um arquivo `package.json` com o conteúdo `{"homepage":"https://devshield.invalid/teste"}`. Crie fora da pasta um TXT com apenas `https://devshield.invalid/teste` e importe esse TXT nas opções de uma instalação de teste. Escolha a pasta temporária. O painel deve mostrar a correspondência de URL. Altere o endereço no manifesto e aguarde a saída do alerta. A importação substitui a lista anterior.

## Compilar e verificar

Em uma cópia do repositório no Windows com PowerShell 5.1 ou 7 e .NET Framework 4.8, execute `.\build.ps1`. O script compila com avisos tratados como erros, roda os testes locais e gera os arquivos em `dist`. Para gerar somente o executável, use `.\build.ps1 -SkipMsi`. Não há restauração de pacotes de terceiros. Para testar opcionalmente a conectividade usando apenas o exemplo público do OSV, execute `.\obj\Tests.exe --osv-public-example`.

A verificação do MSI inspeciona as tabelas, extrai os arquivos em uma pasta temporária e compara os hashes. Para testar o ciclo completo em uma conta Windows descartável, instale o MSI, abra pelo menu Iniciar, monitore uma pasta de teste, saia pela bandeja e desinstale em **Configurações → Aplicativos**. Confira a remoção do executável e do atalho e a preservação do projeto.

## Desinstalar

Escolha **Sair** na bandeja. Remova **APIBrasil Dev Shield** em **Configurações → Aplicativos**. Preferências e lista local permanecem na pasta de dados do usuário. Para apagá-las, remova apenas a pasta `%LOCALAPPDATA%\APIBrasil\DevShieldData` após encerrar o programa.

## Licença

Código e regras próprias sob [Apache-2.0](LICENSE). Nenhuma base de terceiros acompanha o instalador. Consulte as [licenças das fontes do OSV](https://google.github.io/osv.dev/data/) e os [termos da abuse.ch](https://abuse.ch/terms-of-use/). O uso comercial da API da abuse.ch pode exigir assinatura.
