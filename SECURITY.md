# Política de segurança

## Versões com suporte

As correções de segurança entram na [versão mais recente do Dev Shield](https://github.com/APIBrasil/apibrasil-dev-shield/releases/latest). Antes de relatar um problema, confira se ele ainda ocorre nela.

## Como relatar uma vulnerabilidade

**Não abra uma issue pública para relatar uma vulnerabilidade.**

Envie um e-mail para [contato@apibrasil.com.br](mailto:contato@apibrasil.com.br) com o assunto `[Dev Shield] Vulnerabilidade` e inclua:

- a versão do Dev Shield e do Windows;
- os passos para reproduzir, de preferência com um projeto de exemplo;
- o impacto que você identificou;
- uma sugestão de correção, se tiver.

Remova senhas, tokens, chaves e dados de clientes de arquivos, logs e capturas de tela antes de enviar.

Pedimos que você aguarde a correção antes de divulgar os detalhes. Se quiser, seu nome entra nos créditos.

## O que relatar por e-mail

- Execução de código ou de scripts durante a leitura de um projeto.
- Exposição de credenciais em alertas, logs, histórico ou relatórios em PDF.
- Envio de dados a serviços externos com as consultas desligadas.
- Leitura, alteração ou remoção de arquivos fora do esperado, inclusive na quarentena, na restauração e nos reparos.
- Falhas no instalador, na atualização ou no download das listas.
- Formas de esconder do scanner um pacote malicioso ou uma credencial que ele deveria detectar.

## O que pode ir para as issues

- Falsos positivos e sugestões de novas regras.
- Erros de interface, de desempenho ou de documentação.

Vulnerabilidades em pacotes de terceiros devem ser relatadas a quem mantém o pacote.
