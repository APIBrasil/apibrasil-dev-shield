# APIBrasil Dev Shield para Windows

**Proposta da versão 0.1** · Monitor de dependências para projetos Node.js e Python

## O que acontece ao escolher uma pasta

Você seleciona uma pasta local, por exemplo `D:\www`. O Dev Shield faz uma primeira leitura dos projetos e acompanha mudanças nas subpastas. A janela mostra a pasta, a última verificação, o estado das fontes e os alertas. Fechar a janela mantém o aplicativo na bandeja. Você pode pausar, retomar, verificar agora, trocar a pasta ou sair.

Cada alerta identifica o projeto, o pacote e a versão quando disponíveis, o arquivo, a evidência e a ação sugerida. Por exemplo, se uma dependência passar a baixar e executar um arquivo durante a instalação, o alerta indica qual script merece revisão. O aviso omite argumentos, tokens e o conteúdo de segredos.

## Como o monitor identifica riscos

| Origem | O que verificar | Como interpretar |
| --- | --- | --- |
| Node.js | `package.json`, inclusive no `node_modules`, e `package-lock.json` | Versões declaradas ou resolvidas, URLs e scripts de instalação |
| Python | `requirements.txt`, metadados `.dist-info/METADATA` em ambientes locais e arquivos `.pth` | Versões exatas ou instaladas e indícios de execução automática |
| Regras locais | Combinações de download e execução, código ofuscado com execução dinâmica, acesso a credenciais associado a envio de dados | Evidência a revisar. Um script de instalação por si só é comum |
| [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) | Ecossistema, nome e versão exata de pacotes selecionados para consulta | Separar vulnerabilidades de relatos de pacote malicioso [MAL da OpenSSF](https://openssf.org/blog/2026/05/20/detecting-malicious-packages-using-the-osv-api/) |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Comparar URLs encontradas nos arquivos analisados com a lista local de URLs de distribuição de malware | Mostrar correspondência exata, data e cobertura da lista. Nunca abrir o endereço detectado |

Uma faixa de versões não identifica a versão instalada. O monitor deve indicar quando faltam dados para consultar uma dependência. Ele só observa ambientes dentro da pasta escolhida. Instalações globais ou ambientes Python externos ficam fora da cobertura.

## Privacidade e distribuição

- A análise local funciona sem conta. Consultas ao OSV ficam desativadas até você autorizar o envio dos nomes, versões e ecossistemas. A interface avisa sobre nomes privados antes da ativação.
- O URLhaus aceita uma lista importada ou atualização com chave própria. A chave fica protegida pelo Windows por usuário. O monitor nunca envia os links do projeto ao URLhaus.
- Falha de rede, fonte desativada, lista vencida ou arquivo inacessível aparecem como limites de cobertura. Nenhuma dessas situações equivale a uma verificação bem-sucedida.
- Proposta de licença [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) para o código e as regras próprias. Distribuir o aplicativo sem chaves e sem bases de terceiros. Os [termos da abuse.ch](https://abuse.ch/terms-of-use/) e as [licenças das fontes do OSV](https://google.github.io/osv.dev/data/) continuam aplicáveis.

## Funcionamento no Windows

O aplicativo usa C# e Windows Forms com .NET Framework 4.8 ou superior. Um instalador por usuário dispensa privilégios administrativos. A inicialização com o Windows é opcional. A configuração local fica fora dos projetos.

O monitor agrupa eventos do sistema de arquivos e processa mudanças em segundo plano. Uma nova leitura recupera eventos perdidos e reconcilia alertas após pausas. A leitura tem limites de tamanho, ignora junções e links simbólicos e evita executar comandos dos projetos. A mesma evidência não deve gerar avisos repetidos a cada gravação.

## Limites e próximos passos

O modo inicial avisa sem alterar arquivos. Um monitor de pasta pode receber o evento depois que o [npm](https://docs.npmjs.com/cli/v11/using-npm/scripts/) ou o [pip](https://pip.pypa.io/en/stable/topics/secure-installs/) já executou código. Prevenção antes da instalação requer uma integração própria com cada gerenciador. Quarentena reversível e bloqueio exigem uma política separada.

Uma etapa posterior pode adicionar [YARA-X](https://github.com/VirusTotal/yara-x) para regras locais sobre binários e [MalwareBazaar](https://bazaar.abuse.ch/api/) para consultar hashes com consentimento. O monitor complementa o antivírus do Windows.

## Critérios de aceitação

1. Selecionar uma pasta de teste com projetos aninhados e identificar as versões das dependências de projetos Node.js e Python sem executá-las.
2. Criar, editar, renomear e excluir arquivos de teste. Atualizar o painel, eliminar duplicatas e remover alertas que perderam a causa.
3. Simular uma URL da lista, um alerta de vulnerabilidade, um registro MAL e uma falha de rede. Exibir resultados distintos.
4. Confirmar que o modo local não faz consultas externas e que os avisos não expõem segredos.
5. Testar instalação e remoção em ambiente isolado, sem alterar as pastas monitoradas. Documentar o que depender de teste manual.
