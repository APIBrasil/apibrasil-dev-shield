# Plano de implementação do APIBrasil Dev Shield

**Objetivo** — disponibilizar um monitor de pastas instalável no Windows. O escopo está na [especificação aprovada](../specs/2026-12-22-dev-shield-design.md).

**Arquitetura** — Um núcleo de leitura produz registros por arquivo. O monitor reconcilia esses registros e a janela mostra os resultados de cada verificação. Os conectores opcionais usam cópias dos dados. A interface nunca executa arquivos de projetos.

**Plataforma** — C# 5, .NET Framework 4.8 ou superior, Windows Forms, PowerShell e Windows Installer. A compilação usa o compilador do sistema. O aplicativo funciona sem conta e sem privilégios administrativos.

## Pontos de revisão

- Pastas renomeadas, fila sobrecarregada e eventos agrupados exigem uma nova leitura.
- Junções e arquivos grandes ou incompletos não devem travar o restante da leitura.
- Metadados inválidos ou faixas de versão não autorizam a consulta de uma versão presumida.
- Chaves, parâmetros de URLs e conteúdo de scripts não aparecem em notificações.
- Uma fonte indisponível reduz a cobertura e mantém os achados locais visíveis.

## Entregas e testes

Cada etapa começa pelo teste indicado, passa pela confirmação da falha e termina com a execução bem-sucedida do teste. A integração final usa `./build.ps1` e valida os artefatos antes do commit.

### 1. Leitura dos projetos

- [x] Em `tests/AnalysisTests.cs`, ler entradas válidas e inválidas de npm, pip, METADATA e scripts de instalação. Comparar a versão e verificar que os argumentos confidenciais não aparecem nos alertas.
- [x] Em `src/Analysis`, implementar `FileAnalyzer.Analyze(string path, string text)` para produzir `FileReport` com pacotes, URLs, evidências e limites de cobertura definidos em `src/Models.cs`. Testar sem acesso à rede.

### 2. Fontes opcionais

- [x] Em `tests/SourceTests.cs`, simular resultados vazios, MAL, vulnerabilidades, arquivos de lista, falhas e respostas truncadas.
- [x] Em `src/Sources`, implementar comparação local com `UrlhausList` e lotes de `OsvClient`. Restringir hosts de saída, volume e duração das consultas. Testar a ordem dos resultados.

### 3. Monitor e interface

- [x] Em `tests/MonitorTests.cs`, criar e alterar uma árvore temporária. Conferir mudanças, renomeação, exclusão e restauração após pausa. Testar o modo sem rede.
- [x] Em `src/Monitoring`, reconciliar mudanças com `FileSystemWatcher`, consolidar alertas por identidade e cancelar leituras ao trocar de pasta.
- [x] Em `src/Desktop`, conectar a bandeja, painel e controles de fontes. Em `tests/DesktopTests.cs`, conferir estados iniciais e resultados. Verificar a composição renderizada.

### 4. Instalação e entrega

- [x] Em `tests/InstallerTests.ps1`, validar destino por usuário, atalhos, arquivos empacotados e remoção sem tocar nas pastas de projetos.
- [x] Gerar um MSI com `packaging/Build-Msi.ps1`. Incluir executável, licença e orientação de uso. Validar a extração em pasta isolada e a estrutura das ações de instalação e remoção.
- [x] Gerar o pacote pelo script de build, verificar hashes, executar testes integrados, revisar diferenças no Git e documentar limites no README.
