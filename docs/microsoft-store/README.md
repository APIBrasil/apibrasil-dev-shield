# Publicar o Dev Shield na Microsoft Store

O pacote para a loja contém o mesmo `DevShield.exe` da release, o guia e a licença. Ele usa Windows Desktop a partir da compilação 19041 e .NET Framework 4.8. A certificação e a distribuição pela Microsoft Store são independentes dos downloads do GitHub.

## Identidade da APIBrasil

Na [conta empresarial do Partner Center](https://partner.microsoft.com/dashboard/apps-and-games/overview), abra o produto MSIX do Dev Shield. Na primeira vez, escolha **Novo produto → Aplicativo MSIX ou PWA** e reserve o nome **APIBrasil Dev Shield** se estiver disponível. Evite criar um segundo produto se a reserva já existir.

Copie os campos de [Gerenciamento de produtos → Identidade do produto](https://learn.microsoft.com/pt-br/windows/apps/publish/view-app-identity-details) para as variáveis de repositório do GitHub em **Settings → Secrets and variables → Actions → Variables**. Os valores aparecem no manifesto e não incluem segredos.

| Variável | Valor exato do Partner Center |
| --- | --- |
| `STORE_IDENTITY_NAME` | `Package/Identity/Name` |
| `STORE_PUBLISHER` | `Package/Identity/Publisher`, incluindo `CN=` |
| `STORE_PUBLISHER_DISPLAY_NAME` | `Package/Properties/PublisherDisplayName` |
| `STORE_DISPLAY_NAME` | Nome reservado do aplicativo em português |

## Gerar o MSIX

A release da `stable` chama [Pacote para a Microsoft Store](https://github.com/APIBrasil/apibrasil-dev-shield/actions/workflows/store-msix.yml) depois de publicar os três downloads. Também é possível executar esse fluxo na `stable` após preencher a identidade, sem criar outra release. O fluxo confere o commit, o SHA-256 e a assinatura do EXE publicado.

Com os quatro campos preenchidos, baixe o artefato **DevShield-Microsoft-Store** da execução e extraia o arquivo `.msix`. Se todos os campos estiverem vazios, o fluxo valida um pacote de teste que fica no runner. Uma configuração incompleta interrompe o empacotamento.

Para testar localmente em um Windows com o SDK instalado, execute na raiz do projeto em PowerShell.

```powershell
.\build.ps1 -SkipMsi
.\packaging\Build-Store.ps1 -TestPackage
```

Se o SDK estiver em outra pasta, informe o caminho de `makeappx.exe` com `-MakeAppx`. O teste grava em `obj\Store`. Para gerar o pacote de envio localmente, defina as quatro variáveis no ambiente, coloque o EXE da release correspondente em `dist` e execute `.\packaging\Build-Store.ps1` sem o modo de teste. A saída fica em `dist\Store`.

A [numeração da Store](https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/package-version-numbering) exige o primeiro número positivo e o último igual a zero. O script soma 1 ao primeiro número da versão do EXE. A release `0.4.10` corresponde ao MSIX `1.4.10.0`.

## Submeter para certificação

1. Abra a submissão do produto no Partner Center. Em **Pacotes**, envie o MSIX com a identidade reservada. A [Microsoft assina o pacote da Store](https://learn.microsoft.com/pt-br/windows/apps/publish/get-started) após a certificação. O arquivo gerado pelo fluxo não é um instalador para distribuição direta.
2. Complete a [listagem em português](listagem-pt-BR.md), o contato de suporte, a classificação etária e os detalhes de preço e disponibilidade. Use a [política de privacidade](https://github.com/APIBrasil/apibrasil-dev-shield/blob/stable/docs/privacidade.md) e as capturas da versão submetida.
3. Justifique `runFullTrust` e inclua as instruções de teste. Antes da publicação ampla, valide a instalação, a atualização, a bandeja, a varredura em segundo plano, o PDF, o acesso aos dados, a inicialização opcional e o alias de linha de comando em uma conta de teste do Windows.
4. Envie à Microsoft e acompanhe a certificação no Partner Center. Só divulgue o link do produto quando estiver disponível para o público escolhido.
