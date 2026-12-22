# Plano de implementação das atualizações do Dev Shield

Este plano segue a [especificação de atualização](../specs/2026-12-22-atualizacoes-design.md).
Usar `subagent-driven-development` por frente de trabalho ou `executing-plans` para execução direta.

**Objetivo** — Renovar as listas a cada 24 horas, instalar a versão estável por um botão e reduzir trabalho e alertas incorretos.

**Arquitetura** — O monitor decide quais listas baixar e reutiliza a transferência existente. O programa verifica um manifesto CMS assinado antes da instalação. Uma segunda instância aguarda a saída da primeira e aplica o pacote aprovado.

**Tecnologias** — WinForms, .NET Framework 4.8, Windows Installer, PowerShell e GitHub Actions.

## Restrições globais

- Preservar os três downloads da `stable`, a pasta de dados e os comandos de linha de comando.
- Ativar listas públicas por padrão e manter OSV opcional. Usar a chave salva apenas com URLhaus.
- Manter os dados de teste sintéticos e os logs livres de valores privados. Separar o canal MSIX.
- Em cada etapa, reproduzir a falha, implementar a correção, repetir o teste e registrar o resultado antes da integração.

## Pontos de revisão

- Reinício ou suspensão com uma fonte vencida e outra ainda válida.
- Importação antiga ou lista alterada com o mesmo tamanho e data.
- Arquivo de atualização diferente do que consta no manifesto.
- Varredura ativa ou pasta do EXE sem permissão de gravação.
- Segredos de mais de um tipo e referências no mesmo arquivo.

## 1. Desempenho e precisão

- [x] Em `tests/ResultPerformanceTests.cs`, medir com `GC.GetAllocatedBytesForCurrentThread()` uma reavaliação de 1.000 pacotes e comparações de grafia. Reproduzir a reutilização de lista obsoleta em `tests/InspectionTests.cs`.
- [x] Em `src/Models.cs` guardar a chave imutável. Em `src/Analysis/PackageSpelling.cs` comparar trechos por índice. Em `src/Monitoring/LocalFeeds.cs` garantir que a leitura completa perceba alterações.
- [x] Testar `CredentialSignals.Read` com senha e credenciais de provedores no mesmo arquivo, Bearer entre aspas externas, exemplos e referências de ambiente. Corrigir em `src/Analysis/CredentialSignals.cs` e invalidar entradas desatualizadas do cache de análise.
- [x] Executar `./build.ps1 -SkipMsi` em cópia isolada. Conferir a redução de alocações e os alertas por tipo.

## 2. Bases diárias

- [x] Com HTTP simulado, testar o primeiro uso, 23 h 59 min, 24 h, reinício, importação manual, falha de uma fonte, ausência de chave, opção desligada e saída.
- [x] Em `src/SettingsStore.cs` e `src/Desktop/Preferences.cs` persistir a opção. No erro de leitura, desativar comunicação até recuperação dos ajustes.
- [x] Integrar `src/Sources/FeedUpdater.cs` ao timer de `src/Desktop/ShieldContext.cs`. Serializar por fonte, distinguir downloads válidos de arquivos importados e limitar novas tentativas.
- [x] Confirmar reavaliação após sucesso, recuperação após erro de conexão e ausência de downloads automáticos na CLI.

## 3. Verificação de versões

- [x] Em `tests/UpdateTests.cs`, testar versão antiga, atual, preliminar, resposta grande, redirecionamento externo, assinatura diferente e conteúdo modificado.
- [x] Em `packaging` criar o manifesto binário `DevShield-update.p7m`, contendo a identificação do produto, versão e SHA-256 do EXE e MSI. Assinar com o certificado usado para o EXE em `.github/workflows/release-windows.yml`.
- [x] Usar `src/Updates` para consultar o link público da release estável, validar versão e assinatura CMS pelo certificado fixado e conferir o hash dos bytes baixados. Aceitar só endereços HTTPS de distribuição do GitHub.
- [x] Verificar o pacote com dados de teste e incluir uma checagem do manifesto real antes da publicação.

## 4. Instalação e retorno

- [x] Testar canais segundo a identidade do pacote, o caminho e o registro do MSI. Simular pasta indisponível, troca de arquivo e erro de instalação.
- [x] Em `src/Desktop/Dashboard.cs` e `src/Desktop/ShieldContext.cs`, ligar o botão **Atualizar** à operação em segundo plano, bloquear cliques concorrentes e preservar varreduras manuais.
- [x] Em `src/Program.cs` e `src/Updates`, limitar a segunda instância à atualização do processo de origem. Conferir novamente os arquivos. Usar `msiexec /i` por usuário sem reiniciar o computador ou `File.Replace` com recuperação para o EXE portátil. Reabrir a cópia verificada.
- [x] Conferir se a edição com identidade de pacote continua no canal da Store.

## 5. Publicação

- [x] Atualizar `README.md`, guia, privacidade e listagem da Store. Revisar as mudanças e validar o build integrado e os pacotes.
- [x] Em cópia limpa executar `./build.ps1 -PrepareRelease -ReleaseTags @(git tag --list 'v*')` com as tags da raiz, `./obj/Tests.exe --tray-smoke`, `./packaging/Build-Distribution.ps1` e o teste MSIX.
- [x] Integrar por PR na `stable`, acompanhar o workflow e baixar os arquivos publicados. Conferir a assinatura, os hashes, o manifesto e as cópias do EXE nos pacotes.
