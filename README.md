<p align="center">
  <img src="docs/media/dev-shield.svg" width="100%" alt="APIBrasil Dev Shield — Monitor de segurança para projetos no Windows">
</p>

<p align="center">
  <strong>Windows</strong> &nbsp; · &nbsp; .NET Framework 4.8 &nbsp; · &nbsp; <a href="LICENSE">Apache 2.0</a>
</p>

<p align="center">
  <a href="docs/media/demonstracao.mp4"><b>▶ Assistir à demonstração de 30 s</b></a> &nbsp; · &nbsp;
  <a href="#primeiros-passos">Primeiros&nbsp;passos</a> &nbsp; · &nbsp;
  <a href="#fontes-e-privacidade">Privacidade</a> &nbsp; · &nbsp;
  <a href="docs/guia/README.md">Guia&nbsp;completo</a>
</p>

# APIBrasil Dev Shield

Descubra qual dependência tem uma CVE, qual workflow pede permissões demais ou qual `.env` pode entrar no próximo commit. O Dev Shield monitora uma pasta do Windows e mostra **o motivo do alerta, o arquivo e o que revisar**.

[![Visão geral do projeto de exemplo com cinco alertas, filtro de CVEs e botão Mostrar no Explorador](docs/media/visao-geral.png)](docs/media/visao-geral.png)

*Projeto de exemplo. Clique na captura para ampliá-la.*

## Demonstração

[**Assistir ao vídeo em MP4**](docs/media/demonstracao.mp4) · 30 segundos · Sem áudio · Instruções na tela

<details>
<summary><strong>Ver a prévia animada aqui mesmo</strong></summary>

[![Prévia acelerada da leitura da pasta, da revisão de uma CVE e do reparo do .gitignore](docs/media/previa.gif)](docs/media/demonstracao.mp4)

</details>

| Tempo | O que acontece no projeto de exemplo |
| --- | --- |
| 00:00 | O scanner lê a pasta e agrupa cinco alertas por nível. |
| 00:07 | O filtro **CVEs** revela a versão afetada do pacote e a correção indicada para a falha. |
| 00:11 | Em **Git**, o reparo inclui `/.env` no `.gitignore`. A nova leitura mantém o alerta do workflow. |
| 00:19 | **Logs ao vivo** e **Histórico** permitem comparar as duas verificações. |
| 00:26 | **Fontes e ajustes** reúne as consultas opcionais e as listas de URLs. |

## Primeiros passos

[**Baixar a versão mais recente para Windows**](https://github.com/APIBrasil/apibrasil-dev-shield/releases/latest) · Requer .NET Framework 4.8 ou superior.

| Download | Como usar |
| --- | --- |
| `DevShield.exe` | Abra o programa diretamente, sem instalar. |
| `APIBrasil-Dev-Shield-<versão>.msi` | Instale ou atualize o programa para o seu usuário do Windows. |
| `APIBrasil-Dev-Shield-<versão>-portable.zip` | Extraia o executável, o guia e a licença para uma pasta de sua escolha. |

1. **Abra o Dev Shield.** Use o menu Iniciar se instalou pelo MSI ou abra `DevShield.exe`.
2. **Escolha a pasta dos projetos.** Acompanhe a leitura em **Visão geral**. Ao reabrir o aplicativo, o último resultado salvo fica visível enquanto o monitor confere as alterações.
3. **Filtre a lista.** Clique em **Críticos**, **Altos** ou **Revisar** na legenda. Use **CVEs** para restringir os resultados a vulnerabilidades identificadas. Clique de novo para desfazer o filtro.
4. **Localize o arquivo.** Selecione a linha e clique em **Mostrar no Explorador**. O menu de clique direito e <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>E</kbd> fazem o mesmo. O Explorador abre a pasta com o arquivo selecionado, sem executá-lo. A ação aceita caminhos de até 259 caracteres.

**Atualizar o programa.** No topo da janela, clique em **Atualizar** para baixar a versão estável do GitHub, conferir a assinatura do manifesto e o arquivo, instalar e reabrir o Dev Shield. A instalação MSI continua por usuário. No modo portátil, só o executável é substituído. Se sua versão ainda não tem o botão, escolha **Sair** na bandeja e baixe a nova versão uma vez.

O EXE usa um certificado autoassinado. O Windows pode mostrar um aviso de editor desconhecido. [Veja como conferir a assinatura](docs/guia/README.md#conferir-a-assinatura).

## Escanear uma pasta, um disco ou o PC completo

Clique em **Escanear** no painel ou na bandeja. Escolha **Pasta**, **Unidade de disco** ou **PC completo** e clique em **Iniciar**. O Dev Shield lê os arquivos de projeto compatíveis nas unidades locais selecionadas sem trocar a pasta monitorada.

Durante a leitura, clique no **X** para continuar em segundo plano. Abra **Escanear** de novo para acompanhar o progresso. Se a janela estiver oculta ao terminar, o Dev Shield envia um aviso pela bandeja do Windows. Clique no aviso ou em **Escanear** para ver o resultado. Para interromper a leitura, use **Cancelar**.

**Quarentena automática** e **relatório em PDF** vêm marcados. Para identificar malware e consultar CVEs, confira a opção do OSV nessa janela. A quarentena automática só move pacotes npm instalados com aviso de malware confirmado pelo OSV. CVEs e suspeitas ficam para revisão.

Use **Abrir PDF** no resultado ou **Escanear → Quarentena** para restaurar um pacote. [Veja como funcionam a cobertura, a restauração e os relatórios](docs/guia/README.md#varredura-manual).

## Do alerta ao arquivo

| Dependência vulnerável | Arquivo de ambiente exposto ao Git |
| --- | --- |
| [![Detalhes da CVE, nota CVSS e versão corrigida](docs/media/cve.png)](docs/media/cve.png) | [![Alerta de .env e botão Reparar .gitignore](docs/media/git.png)](docs/media/git.png) |
| Confira pacote, versão e correção. Quando há uma declaração direta compatível, **Reparar dependência** pede confirmação e confere a nova versão no OSV e nas listas locais de pacotes antes de editar. A instalação fica por sua conta. | **Reparar .gitignore** acrescenta a regra na pasta do `.env`. Se o Git já rastreia o arquivo, revise o índice e o histórico. A regra sozinha não remove dados já publicados. |

### O que o scanner verifica

| Área | Exemplos de sinais |
| --- | --- |
| **Dependências** | Versões em manifestos e arquivos de lock de Node.js, Python, PHP, .NET, Go e Rust. Pacotes maliciosos nas listas locais ou no OSV e CVEs com a consulta ativada. |
| **Nomes parecidos** | Grafia próxima à de um pacote popular. |
| **Scripts externos** | Arquivos locais acionados na instalação de pacotes npm ou Composer. |
| **Credenciais** | JWTs, chaves privadas e tokens reconhecidos pelo formato. Em campos sensíveis, também procura valores que parecem chaves aleatórias ou senhas fortes. Os alertas ocultam os valores. |
| **Agentes de IA e MCP** | Instruções de projeto, regras de editores, tarefas automáticas e servidores MCP. |
| **Git e GitHub Actions** | Regras do `.gitignore`, hooks, cópia de arquivos sensíveis, exposição de segredos e permissões de workflows. |
| **Extensões do VS Code** | Recomendações e manifestos de extensões. A leitura das extensões instaladas é opcional. |
| **Docker** | Portas expostas, privilégios excessivos, acesso ao host e cópia de arquivos sensíveis. |

## Investigar alertas

Use **Ctrl+F** para buscar um projeto, caminho, motivo, pacote ou CVE na área aberta. Em **Filtros**, escolha a origem, agrupe as ocorrências e compare as verificações completas. **Investigar** mostra o risco e as ações disponíveis. **Limpar** retira os alertas da área até a próxima verificação. Na **Visão geral**, limpa todas as áreas. **Ctrl+Z** desfaz a última limpeza.

Para silenciar uma ocorrência específica no painel e na bandeja, use **Ignorar** ou **Falso positivo** e informe o motivo. Consulte ou reative as decisões em **Filtros → Alertas ignorados**. O histórico e os comandos de terminal preservam os achados.

Abra **Fontes e ajustes → Desempenho e exclusões** para escolher pastas ignoradas, ajustar quantos arquivos ler em paralelo e ativar o modo econômico. As metas de CPU e memória permitem picos temporários. Confira o que ficou de fora em **Cobertura**, no rodapé.

## Fontes e privacidade

Consulte a [política de privacidade do Dev Shield](docs/privacidade.md) para conhecer os dados locais, as consultas opcionais e as formas de apagar os registros.

O Dev Shield baixa as listas públicas de ameaças **a cada 24 horas** enquanto estiver aberto, inclusive na bandeja. O URLhaus participa se houver uma chave válida salva. Para desligar, desmarque **Atualizar listas automaticamente a cada 24 horas** em **Fontes e ajustes** e salve. As consultas de pacotes ao OSV começam desligadas.

| Fonte | Como funciona |
| --- | --- |
| [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) | Recebe nome, versão exata e ecossistema dos pacotes, **inclusive privados**. Mantenha a consulta desligada se esses dados forem confidenciais. |
| npm e PyPI | A manutenção começa com dados locais. A consulta externa exige autorização separada em **Fontes e ajustes** e um clique em **Investigar → Consultar manutenção**. O registro recebe o nome do pacote escolhido, inclusive se for privado. |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | Complementa os resultados do OSV por identificador público GHSA. Avisos equivalentes aparecem juntos. |
| [CISA KEV](https://github.com/cisagov/kev-data) | O scanner compara as CVEs com o catálogo local de falhas com exploração conhecida. Uma correspondência recebe prioridade crítica. |
| [URLhaus](https://urlhaus.abuse.ch/api/), [Phishunt](https://phishunt.io/), [TweetFeed](https://tweetfeed.live/blocklists/) e [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Importe ou baixe listas para comparar URLs no computador. O download do URLhaus requer chave. O scanner não visita os endereços encontrados. |
| [Datadog Security Labs](https://github.com/DataDog/malicious-software-packages-dataset#usage) | Detecta pacotes maliciosos e versões comprometidas em listas separadas para npm e PyPI. A comparação funciona offline, mesmo com o OSV desligado. |

Listas importadas ou de origem desconhecida permanecem locais. Para incluir uma delas na renovação, selecione a fonte em **Fontes e ajustes** e baixe a lista manualmente uma vez. [Veja os formatos e os limites](docs/guia/README.md#atualizar-as-listas-de-urls-e-pacotes).

Os três serviços de vulnerabilidades compartilham uma opção. O OSV fornece a busca inicial, e o aplicativo reutiliza as respostas em cache. Confira o rodapé se uma fonte falhar ou a leitura ficar incompleta.

<details>
<summary><strong>Ver histórico, atalhos e limites de leitura</strong></summary>

[![Histórico com duas verificações da mesma pasta e alertas da leitura selecionada](docs/media/historico.png)](docs/media/historico.png)

| Atalho | Ação |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>1</kbd> | Voltar ao painel |
| <kbd>Ctrl</kbd> + <kbd>L</kbd> | Acompanhar os logs ao vivo |
| <kbd>Ctrl</kbd> + <kbd>H</kbd> | Consultar o histórico local |
| <kbd>Enter</kbd> | Ver os detalhes do alerta selecionado |
| <kbd>Ctrl</kbd> + <kbd>Shift</kbd> + <kbd>E</kbd> | Mostrar o arquivo no Explorador |

O monitor acompanha uma pasta por vez. A leitura cobre até 60 mil arquivos relevantes e 8 MiB por arquivo de texto. A tabela permite percorrer todos os alertas disponíveis. A ausência de alertas não garante que o projeto esteja seguro.

</details>

## Compilar e testar

No Windows com .NET Framework 4.8 e PowerShell 5.1 ou 7, execute na raiz do repositório.

```powershell
.\build.ps1
```

O script executa os testes e gera o executável, o MSI e o ZIP portátil em `dist`. A versão avança após a validação dos dois pacotes. Para testar e gerar apenas o executável, use `.\build.ps1 -SkipMsi`.

A cada push na `stable`, o [GitHub Actions](https://github.com/APIBrasil/apibrasil-dev-shield/actions/workflows/release-windows.yml) compila o commit no Windows e publica os três downloads e o manifesto assinado `DevShield-update.p7m` se os testes passarem. Para iniciar uma série inédita, use `X.Y.0` em `VERSION`. Nas publicações seguintes, o fluxo incrementa o último número da maior versão entre `VERSION` e as tags `vX.Y.Z`. Ele cria a tag no commit enviado, sem gravar outro commit na `stable`.

Depois da release, o fluxo valida também o [pacote MSIX para a Microsoft Store](docs/microsoft-store/README.md). O envio para certificação é uma etapa separada.

### Verificar um projeto antes de instalar pacotes

Na raiz do projeto que deseja verificar, execute no PowerShell com o Dev Shield instalado.

```powershell
$shield = Join-Path $env:LOCALAPPDATA 'APIBrasil\DevShield\DevShield.exe'
$check = Start-Process -FilePath $shield -ArgumentList '--check', ('"' + $PWD.Path + '"') -WindowStyle Hidden -Wait -PassThru
$check.ExitCode
```

| Código | Como interpretar |
| --- | --- |
| `0` | A verificação terminou sem bloqueios nas regras disponíveis. |
| `1` | Há alertas para revisar. |
| `2` | A verificação ficou incompleta ou não pôde ser concluída. |

Consulte o [guia de uso](docs/guia/README.md) para configurar o hook de pré-commit, entender o armazenamento local, testar as listas com dados fictícios e consultar os limites de cada reparo.

## Licença

O código e as regras próprias usam a [licença Apache 2.0](LICENSE). A marca e os logotipos pertencem à APIBrasil. As fontes externas têm [licenças e condições próprias](docs/guia/README.md#licença).
