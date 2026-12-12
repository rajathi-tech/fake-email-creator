cat > fake_email_detector.html << 'EOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fake Email Detector</title>
<style>
:root{color-scheme:light;--bg:#e8eef4;--card:#fff;--ink:#14263d;--muted:#52647a;--line:#b9c7d6;--blue:#1f4fbf;--ok:#17734a;--warn:#8f5b00;--bad:#b3261e}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0f1826;--card:#182437;--ink:#e6eef8;--muted:#9fb0c5;--line:#33465f;--blue:#7da6ff;--ok:#5fd09c;--warn:#f0bd55;--bad:#ff8a80}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,"Noto Sans",sans-serif}
main{max-width:760px;margin:auto;padding:24px 16px}
h1{margin:0 0 4px;font-size:1.8rem}
p{margin:4px 0 16px;color:var(--muted)}
textarea{width:100%;height:220px;padding:12px;border:2px dashed var(--line);border-radius:6px;background:var(--card);color:var(--ink);font:13px/1.5 ui-monospace,monospace}
button{margin:8px 8px 0 0;padding:10px 18px;border:2px solid var(--blue);border-radius:6px;background:transparent;color:var(--blue);font:inherit;font-weight:600;cursor:pointer}
button.main{background:var(--blue);color:var(--card)}
#out{margin-top:24px}
.verdict{border:4px double currentColor;border-radius:8px;padding:14px;font-size:1.4rem;font-weight:700}
ul{list-style:none;padding:0}
li{background:var(--card);border-left:6px solid currentColor;padding:10px 12px;margin:8px 0;overflow-wrap:anywhere}
li span{color:var(--ink)}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
</style>
</head>
<body>
<main>
<h1>Fake Email Detector</h1>
<p>Paste the full email header below. It is checked in your browser and is not uploaded.</p>
<textarea id="hdr" aria-label="Email header" placeholder="From: ...&#10;Return-Path: ...&#10;Authentication-Results: ..."></textarea>
<button class="main" id="check">Check email</button>
<button id="sample">Load fake sample</button>
<input type="file" id="file" accept=".eml,.txt" aria-label="Open .eml file">
<div id="out" aria-live="polite"></div>
</main>
<script>
const $ = id => document.getElementById(id);

function parse(raw){
  const head = raw.replace(/\r/g,'').trim().split('\n\n')[0].replace(/\n[ \t]+/g,' ');
  const h = {};
  for (const line of head.split('\n')){
    const m = line.match(/^([\w-]+):\s*(.*)$/);
    if (m) (h[m[1].toLowerCase()] ||= []).push(m[2]);
  }
  return h;
}
const first = (h,k) => h[k]?.[0] || '';
const address = v => (v.match(/<([^<>]*)>\s*$/)?.[1] || v.match(/[^\s<>"]+@[^\s<>"]+/)?.[0] || '').toLowerCase();
const domain = v => address(v).split('@')[1] || '';
const related = (a,b) => a === b || a.endsWith('.'+b) || b.endsWith('.'+a);

function analyse(h){
  const res = [];
  let score = 0;
  const add = (level,text,points=0) => { res.push([level,text]); score += points; };
  const from = first(h,'from'), fd = domain(from);
  if (!fd) return null;
  add('ok','Sender address: ' + address(from));

  for (const [key,label,points] of [['return-path','Return-Path',20],['reply-to','Reply-To',25]]){
    const d = domain(first(h,key));
    if (!d) continue;
    if (related(d,fd)) add('ok', label+' matches the sender domain');
    else add('warn', `${label} domain (${d}) differs from From domain (${fd})`, points);
  }

  // Only the topmost result is added by the receiving server
  const auth = first(h,'authentication-results').toLowerCase();
  for (const [k,points] of [['spf',25],['dkim',25],['dmarc',35]]){
    const r = auth.match(new RegExp('\\b'+k+'=(\\w+)'))?.[1];
    if (!r) add('warn', k.toUpperCase()+' result not found', 5);
    else if (r === 'pass') add('ok', k.toUpperCase()+' passed');
    else add(r === 'fail' ? 'bad' : 'warn', k.toUpperCase()+' result: '+r, r === 'fail' ? points : 10);
  }

  const name = from.split('<')[0];
  const shown = name.match(/@([\w.-]+\.\w+)/)?.[1].toLowerCase();
  if (shown && !related(shown,fd)) add('bad', `Display name shows ${shown}, but the real domain is ${fd}`, 40);
  for (const brand of ['paypal','google','amazon','microsoft','apple','sbi','hdfc','icici']){
    const inName = new RegExp('\\b'+brand+'\\b','i').test(name);
    if (inName && !fd.split('.').some(p => p.includes(brand)))
      add('bad', `Name says "${brand}" but the domain is ${fd}`, 35);
  }
  if (fd.includes('xn--')) add('bad','Domain uses punycode (possible look-alike letters)',30);
  return {res, score: Math.min(score,100)};
}

function show(){
  const out = $('out'); out.textContent = '';
  const result = analyse(parse($('hdr').value));
  const el = (tag,cls,text) => { const e = document.createElement(tag); e.className = cls; e.textContent = text; return e; };
  if (!result){ out.append(el('div','verdict warn','No From address found. Paste the full header.')); return; }
  const {res,score} = result;
  const [cls,title] = score >= 60 ? ['bad','Likely fake'] : score >= 25 ? ['warn','Suspicious'] : ['ok','No strong signs of spoofing'];
  const list = document.createElement('ul');
  for (const [level,text] of res){
    const li = el('li',level,'');
    li.append(el('span','',text));
    list.append(li);
  }
  out.append(el('div','verdict '+cls, `${title} (risk ${score}/100)`), list);
}

$('check').onclick = show;
$('sample').onclick = () => {
  $('hdr').value = `From: "PayPal Support" <service@paypa1-secure.xyz>
Return-Path: <bounce@mailer-host.ru>
Reply-To: <help.desk@gmail.com>
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Subject: Your account is locked`;
  show();
};
$('file').onchange = async e => {
  const f = e.target.files[0];
  if (f){ $('hdr').value = (await f.text()).split(/\r?\n\r?\n/)[0]; show(); }
};
</script>
</body>
</html>
EOF
xdg-open fake_email_detector.html
