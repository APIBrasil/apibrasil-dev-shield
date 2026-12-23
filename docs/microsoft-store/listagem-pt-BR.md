# APIBrasil Dev Shield na Microsoft Store

Use este rascunho para preencher a primeira submissão do MSIX para PC em português do Brasil. As releases do GitHub continuam separadas.

## Campos da listagem

### Descrição curta

Antes do próximo commit, revise alertas sobre arquivos .env fora do .gitignore, possíveis credenciais no código e dependências vulneráveis.

### Descrição

Escolha uma pasta de projetos no Windows. O APIBrasil Dev Shield acompanha as mudanças e indica quais arquivos revisar e por quê. O aplicativo requer .NET Framework 4.8 ou superior.

Busque alertas por projeto, pacote ou CVE. Filtre por gravidade e origem, compare verificações completas e clique em Mostrar no Explorador para localizar o arquivo. Se faltar uma regra para o .env, adicione-a ao .gitignore pelo painel. Essa regra não interrompe o rastreamento de arquivos já incluídos no Git.

Em Fontes e ajustes, configure pastas ignoradas e o modo econômico. Para consultar a manutenção de um pacote no npm ou no PyPI, ative a permissão separada e escolha o pacote em Investigar. O registro recebe o nome do pacote escolhido, inclusive se for privado.

A análise local funciona sem conta e sem conexão. As consultas de vulnerabilidades começam desligadas. Se você as ativar, o OSV recebe o nome, a versão exata e o ecossistema dos pacotes, inclusive privados. Mantenha a opção desligada se esses dados forem confidenciais.

As listas públicas de ameaças são atualizadas a cada 24 horas enquanto o programa está aberto. Em Fontes e ajustes, você pode desligar a renovação ou importar listas para comparar URLs e pacotes no seu computador. O URLhaus participa da renovação se você salvar uma chave válida.

Em Escanear, verifique uma pasta, uma unidade ou o PC completo e gere um relatório em PDF. A opção de quarentena automática vem marcada. Com o OSV ativo, o aplicativo pode mover pacotes npm instalados que o serviço identifica como malware.

O monitor acompanha uma pasta por vez. Mesmo no PC completo, a análise cobre apenas arquivos de projeto compatíveis. O Dev Shield não substitui um antivírus. A ausência de alertas não garante que o projeto esteja seguro.

### Recursos do produto

Cadastre cada linha como um recurso, sem marcadores.

```text
Alertas sobre possíveis credenciais no código, com os valores ocultos
Verificação de arquivos .env e reparo do .gitignore
Consulta opcional de vulnerabilidades por versão de pacote
Revisão de permissões em workflows do GitHub Actions e configurações do Docker
Comparação de URLs e pacotes com listas locais
Histórico de verificações por pasta e relatórios em PDF
```

### Palavras-chave sugeridas

Cadastre cada linha em um campo.

```text
segurança de código
dependências vulneráveis
credenciais expostas
análise de projetos
CVE
pré-commit
pacotes maliciosos
```

Na primeira submissão, deixe **Novidades desta versão** em branco. Consulte as orientações da Microsoft para [campos da listagem](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-and-edit-store-listing-info) e [palavras-chave](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/add-additional-information).

## Capturas para PC

As sete capturas em `dist/Store/listagem/` mostram a interface do Dev Shield em português com dados simulados. Cada PNG mede 1600 × 900 px. A pasta é local e fica fora do Git.

| Arquivo na ordem sugerida | Legenda para a Store |
| --- | --- |
| `01-visao-geral.png` | Painel com alertas simulados. Confira a gravidade de cada alerta e localize o arquivo no Explorador. |
| `02-leitura.png` | Acompanhe a análise da pasta de exemplo e confira quantas versões de pacotes o monitor encontrou. |
| `03-cve.png` | Filtre por CVEs para ver a versão afetada e a correção indicada no aviso da vulnerabilidade. |
| `04-git.png` | Revise o alerta do .env e adicione uma regra ao .gitignore da mesma pasta. |
| `05-historico.png` | Selecione a pasta e a data para consultar os arquivos e alertas de uma verificação anterior. |
| `06-fontes.png` | Escolha quais fontes consultar e quais listas de URLs e pacotes usar no computador. |
| `07-escanear.png` | Escolha uma pasta para verificar e gere um relatório em PDF com os alertas por gravidade. |

Para atualizar as imagens, siga os [requisitos de capturas para PC](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/screenshots-and-images). Envie de 1 a 10 PNGs com pelo menos 1366 × 768 px e até 50 MB cada. A Microsoft recomenda pelo menos quatro. Limite cada legenda a 200 caracteres.

Os PNGs de [`docs/media`](../media/) servem apenas como referência. Cinco medem 1200 × 760 px e `listas-locais.png` mede 726 × 733 px.

## Campos privados da certificação

Em [Opções de submissão](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/manage-submission-options), informe a justificativa do [recurso restrito](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations) e as instruções de teste em campos separados.

### Justificativa de `runFullTrust`

O Dev Shield é um aplicativo Win32 em Windows Forms. Precisa de runFullTrust para executar com as permissões do usuário, sem solicitar elevação. Monitora a pasta escolhida em segundo plano, usa a bandeja do Windows e localiza arquivos no Explorador. Pode consultar o Git local para verificar o rastreamento do .env, sem executar scripts do projeto.

A pedido do usuário, o aplicativo pode editar o .gitignore, atualizar declarações de dependências após confirmação e gerar relatórios. Na varredura manual, a quarentena automática pode mover pacotes npm instalados com aviso de malware do OSV. O usuário pode solicitar a restauração pela janela Quarentena.

### Notas para certificação

O teste local dispensa login, internet e chaves. A chave do URLhaus só é necessária para baixar a lista dessa fonte.

1. Em um perfil de teste do Windows, crie uma pasta local vazia e gravável. Dentro dela, crie um arquivo vazio chamado .env, sem extensão .txt, e um package.json contendo apenas {}. Não use credenciais reais.
2. Abra o Dev Shield. Em Fontes e ajustes, mantenha a consulta ao OSV desligada, desmarque a renovação automática das listas e salve. Clique em Escolher pasta e selecione a pasta de teste.
3. Aguarde a leitura. Em Git, selecione o alerta sobre o .env e clique em Mostrar no Explorador. O Windows deve selecionar o arquivo sem abri-lo.
4. Clique em Reparar .gitignore. Confira a regra /.env no novo .gitignore. Após a releitura, o alerta deve desaparecer.
5. Em Escanear, escolha Pasta e confirme o mesmo caminho. Desmarque a consulta ao OSV e a quarentena automática. Mantenha a geração de PDF marcada. Clique em Iniciar e confira se o botão Abrir PDF aparece ao final.
6. Feche a janela. O monitor permanece na bandeja. Para encerrar, clique com o botão direito no ícone e escolha Sair.

## Dados a confirmar no Partner Center

| Campo | O que conferir |
| --- | --- |
| Nome | Confirme a reserva de APIBrasil Dev Shield e a correspondência com o nome de exibição do MSIX. |
| [Categoria](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/msix/categories-and-subcategories) | A categoria sugerida é Developer tools → Utilities. |
| Publicador e suporte | Use a conta empresarial da organização e confirme o contato público de suporte. |
| Site do produto | Considere o [repositório do projeto](https://github.com/APIBrasil/apibrasil-dev-shield). |
| Privacidade | Informe a URL pública da [política do aplicativo](../privacidade.md) após confirmar que ela abre sem login. |

As [políticas da Microsoft Store](https://learn.microsoft.com/en-us/windows/apps/publish/store-policies) exigem uma política de privacidade para aplicativos Win32 (10.5.1) e uma conta empresarial para organizações (10.14).
