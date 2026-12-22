# Atualizações do Dev Shield para Windows

## Bases de ameaças

O aplicativo renova as cinco listas públicas e, se houver chave válida salva, o URLhaus. A opção começa ligada e pode ser desligada em **Fontes e ajustes**. O monitor verifica o vencimento por fonte na abertura e enquanto roda, inclusive na bandeja. Uma lista ausente pode ser baixada na primeira execução. Uma renovação bem-sucedida vale por 24 horas. Após tempo offline, o monitor recupera o atraso ao voltar a funcionar.

Os downloads ocorrem um de cada vez, fora da interface, sem alterar a escolha manual do usuário. Preservam-se listas importadas ou antigas de origem incerta até um download manual nessa fonte. O aplicativo valida cada arquivo antes da troca, mantém a cópia anterior quando há falha e evita tentativas contínuas. As consultas de pacotes continuam opcionais. O histórico local não é enviado.

## Atualização do programa

O botão **Atualizar** consulta a última versão pública estável do repositório oficial. Se houver versão mais nova, o programa baixa apenas os dados de verificação e o arquivo adequado. A release inclui um manifesto assinado pelo certificado de publicação, com versão e somas SHA-256 do EXE e do MSI. O aplicativo exige a identidade esperada, valida assinatura e conteúdo e recusa versões antigas e arquivos inconsistentes. Usar apenas a soma publicada pelo servidor deixaria a verificação dependente de uma única origem.

O MSI atualiza a instalação do usuário pelo Windows Installer. A edição portátil troca o executável no próprio local, sem instalar um segundo aplicativo. A atualização reabre o Dev Shield e mantém as preferências e o histórico. O aplicativo evita interromper uma varredura manual, explica falhas e protege a versão anterior. A edição MSIX usa o canal da loja.

## Desempenho, segurança e precisão

Medir alocações durante reavaliações, evitar processamento repetido, conferir se alterações de arquivo invalidam resultados e reduzir erros ao distinguir exemplos de credenciais expostas. Usar dados sintéticos nos testes. Nunca incluir segredos nos resultados.

## Critérios para publicar

Testar os limites de 24 horas com relógio controlado, importações, falhas de rede, arquivos alterados, versões iguais ou inferiores e atualização por canal. Validar o fluxo de distribuição na `stable` com EXE, MSI, ZIP, manifesto assinado e teste de empacotamento MSIX. A primeira instalação desta versão continua manual para quem está em uma versão sem o botão.
