// Testes das 10 regras adaptadas de SigmaHQ/sigma (DRL 1.1) — dispara e não dispara.
const fs=require('fs');const html=fs.readFileSync(__dirname+'/index.html','utf8');
const js=html.match(/<script>([\s\S]*)<\/script>/)[1];const m={exports:{}};new Function('module','exports',js)(m,m.exports);
const {analyze,SIGMA_RULES,EJEMPLO}=m.exports;const assert=require('assert');
let n=0;const ok=(c,msg)=>{assert.ok(c,msg);n++;};
const has=(log,id)=>analyze(log).hits.some(h=>h.id===id);

// inventário: 10 regras Sigma, todas com título/autor/caminho (atribuição DRL)
ok(SIGMA_RULES.length===10,'esperava 10 regras Sigma, há '+SIGMA_RULES.length);
for(const r of SIGMA_RULES)ok(r.title&&r.author&&r.path.startsWith('rules/'),'atribuição em falta: '+r.id);
ok(html.includes('DRL 1.1')&&html.includes('SigmaHQ/sigma'),'crédito Sigma no rodapé');

// 1. Password Spray: mesma IP, 5+ contas distintas (correlação value_count simplificada)
const spray=['ana','luis','maria','admin','root','soporte'].map(u=>
 'Dec 26 03:10:01 srv sshd[1]: Failed password for '+u+' from 198.51.100.9 port 5000 ssh2').join('\n');
ok(has(spray,'spray'),'spray dispara com 6 contas');
const semSpray=Array(6).fill('Failed password for admin from 198.51.100.9 port 5000 ssh2').join('\n');
ok(!has(semSpray,'spray'),'spray NÃO dispara: 1 conta só (isso é força bruta)');
ok(has(semSpray,'bruta'),'força bruta continua a disparar');

// 2. SQLi (Sigma: keywords, ignora 404)
ok(has('1.2.3.4 - - "GET /p?id=1 UNION%20SELECT password FROM users HTTP/1.1" 200 10','sqli'),'sqli codificado dispara');
ok(has('1.2.3.4 - - "GET /p?id=1 group_concat(table_name) HTTP/1.1" 200 10','sqli'),'sqli group_concat dispara');
ok(!has('1.2.3.4 - - "GET /p?id=1 UNION SELECT x HTTP/1.1" 404 10','sqli'),'sqli com 404 NÃO dispara (filtro Sigma)');
ok(!has('1.2.3.4 - - "GET /productos?categoria=select HTTP/1.1" 200 10','sqli'),'busca normal não dispara sqli');

// 3. XSS (Sigma: keywords, ignora 404)
ok(has('1.2.3.4 - - "GET /buscar?q=%3Csvg onload=alert(1) HTTP/1.1" 200 10','xss'),'xss svg codificado dispara');
ok(!has('1.2.3.4 - - "GET /buscar?q=<script> HTTP/1.1" 404 10','xss'),'xss com 404 NÃO dispara');
ok(!has('1.2.3.4 - - "GET /blog/como-usar-script HTTP/1.1" 200 10','xss'),'artigo sobre script não dispara');

// 4. Traversal (Sigma: variantes codificadas)
ok(has('1.2.3.4 - - "GET /..%252f..%252f..%252fetc%252fpasswd HTTP/1.1" 200 10','traversal'),'traversal duplo-codificado dispara');
ok(has('1.2.3.4 - - "GET /..%c0%af..%c0%afetc/passwd HTTP/1.1" 200 10','traversal'),'traversal %c0%af dispara');
ok(!has('1.2.3.4 - - "GET /blog/../contacto HTTP/1.1" 200 10','traversal'),'.. simples de navegação NÃO dispara');

// 5. User-Agents de reconhecimento (Sigma)
ok(has('1.2.3.4 - - "GET / HTTP/1.1" 200 10 "-" "WPScan v3.8.22"','scanner'),'WPScan dispara');
ok(has('1.2.3.4 - - "GET / HTTP/1.1" 200 10 "-" "feroxbuster/2.10"','scanner'),'feroxbuster dispara');
ok(!has('1.2.3.4 - - "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0 (Windows NT 10.0)"','scanner'),'navegador normal não dispara');

// 6. Código-fonte .git (Sigma)
ok(has('1.2.3.4 - - "GET /.git/config HTTP/1.1" 200 312','source-code'),'.git/config dispara');
ok(!has('1.2.3.4 - - "GET /blog/que-es-git HTTP/1.1" 200 10','source-code'),'artigo sobre git não dispara');
ok(!has('1.2.3.4 - - "GET /.env HTTP/1.1" 404 10','source-code'),'.env não é source-code (é sensitive)');

// 7. Webshell ReGeorg (Sigma: POST + cmd=…)
ok(has('1.2.3.4 - - "POST /uploads/x.php?cmd=connect&target=10.0.0.5 HTTP/1.1" 200 10 "-" "-"','regeorg'),'regeorg dispara');
ok(!has('1.2.3.4 - - "GET /panel?cmd=read HTTP/1.1" 200 10','regeorg'),'GET cmd=read normal NÃO dispara');

// 8. SSTI (Sigma: {{ }} etc., ignora 404)
ok(has('1.2.3.4 - - "GET /buscar?q={{7*7}} HTTP/1.1" 200 10','ssti'),'ssti {{7*7}} dispara');
ok(has('1.2.3.4 - - "GET /buscar?q=%7B%7B7*7%7D%7D HTTP/1.1" 200 10','ssti'),'ssti codificado dispara');
ok(!has('1.2.3.4 - - "GET /buscar?q={{7*7}} HTTP/1.1" 404 10','ssti'),'ssti com 404 NÃO dispara');
ok(!has('1.2.3.4 - - "GET /ofertas?q=2x1 HTTP/1.1" 200 10','ssti'),'busca normal não dispara ssti');

// 9. Utilizador privilegiado criado (Sigma: new user + UID/GID privilegiado)
ok(has('Dec 26 04:00:01 srv useradd[9]: new user: name=soporte2, UID=0, GID=0, home=/root, shell=/bin/bash','priv'),'novo root dispara');
ok(has('Dec 26 04:00:01 srv useradd[9]: new user: name=x, UID=1001, GID=27, home=/home/x, shell=/bin/bash','priv'),'novo sudo (GID 27) dispara');
ok(!has('Dec 26 04:00:01 srv useradd[9]: new user: name=ana, UID=1000, GID=1000, home=/home/ana, shell=/bin/bash','priv'),'utilizador normal NÃO dispara priv');

// 10. Apagar o syslog (Sigma)
ok(has('Dec 26 04:05:01 srv sudo: www-data : COMMAND=/bin/rm -rf /var/log/syslog','clear-log'),'rm syslog dispara');
ok(has('cat /dev/null > /var/log/auth.log','clear-log'),'esvaziar auth.log dispara');
ok(!has('Dec 26 04:05:01 srv logrotate: rotating /var/log/syslog','clear-log'),'logrotate normal não dispara');
ok(!has('rm /tmp/cache-viejo.txt','clear-log'),'rm de cache não dispara');

// exemplo guiado dispara regras Sigma novas e continua vermelho
const ej=analyze(EJEMPLO);
ok(ej.level==='ROJO','exemplo continua vermelho');
ok(ej.hits.some(h=>h.id==='source-code')&&ej.hits.some(h=>h.id==='ssti'),'exemplo dispara source-code + ssti (novas)');
ok(ej.hits.filter(h=>h.sigma).length>=3,'exemplo mostra crédito Sigma em 3+ avisos');

console.log('log-sentinel sigma tests OK ('+n+')');
