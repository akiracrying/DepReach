"""A portable, self-contained view over a CI run. All project data is plain text."""
import base64
import hashlib
import html
import json
import re
from collections import Counter
from datetime import date, datetime, timezone
from itertools import chain, islice

from scripts.discovery import check_path
from scripts.html_report import _reviewed_static_html
from scripts.jvm_class import MAX_METHOD_DESCRIPTOR
from scripts.polyglot import OS_EXPORTS, SNAPSHOTS
from scripts.scan_summary import atomic_output

_LIMIT = 1000
_ARTIFACT_BYTES = 8_000_000

WATCH_LABELS = {
    "new_advisory": "New advisory",
    "advisory_unconfirmed": "Advisory no longer confirmed",
    "severity_changed": "Severity changed",
    "go_import_match": "New Go import match",
    "fix_hints_changed": "Suggested fixes changed",
    "mitigation_expired": "Mitigation review overdue",
    "release_metadata_available": "Release metadata available",
}

# Inline docs/brand/depreach-crown-dark.svg so the report works offline and in installed wheels.
_LOGO = '<svg xmlns="http://www.w3.org/2000/svg" width="600" height="200" viewBox="59 7 600 200" role="img" aria-label="DepReach"><g fill="#f8faff"><g fill-rule="evenodd"><path d="M67 89H100C127 89 146.5 107.7 146.5 134S127 179 100 179H67ZM82.5 103.4V164.6H99.5C118.6 164.6 130.4 152.5 130.4 134S118.6 103.4 99.5 103.4ZM215.6 151.7H166.2C168 161.5 175.5 167.1 186.2 167.1Q196.7 167.1 204.4 159L213.2 168Q202.6 180.5 185.3 180.5C165.5 180.5 151.2 166.2 151.2 146.7C151.2 127.6 165.2 112.6 184.3 112.6C203.9 112.6 216 127.8 216 146.9Q216 149.4 215.6 151.7ZM166.3 140.3H201.2C199.7 131 193.5 125.5 184.1 125.5C175.2 125.5 168 131 166.3 140.3ZM223 114H237.7V123Q245.7 112.6 259.9 112.6C278.6 112.6 291.8 127 291.8 146.5S278.4 180.5 259.9 180.5Q246.3 180.5 238 170.4V204.4H223ZM237.5 146.5C237.5 158.3 245.9 167 257.1 167C268.6 167 276.7 158.3 276.7 146.5C276.7 134.8 268.6 126.1 257.1 126.1C245.9 126.1 237.5 134.8 237.5 146.5ZM300 86H341.4C361.9 86 374 97.9 374 115.3C374 129 366.6 138.9 352.6 143.1L377.2 179H358.2L335.7 145.4H316V179H300ZM316 100.6V131.2H340.3C351.7 131.2 357.8 125.2 357.8 115.6C357.8 106 351.5 100.6 340.1 100.6ZM451.2 160.7C451.2 146.2 462.6 138.6 478.9 138.6Q488.4 138.6 496.5 141.2V139C496.5 129.9 490.7 125.5 480.3 125.5Q469.7 125.5 460 131.2L455 119.5Q466.8 112.8 482.2 112.8C501.6 112.8 511 122.8 511 140.2V179H496.7V171.3Q488.7 180.4 474.4 180.4C460.6 180.4 451.2 172.4 451.2 160.7ZM496.7 152.2Q489.8 149.6 481.6 149.6C471.8 149.6 465.9 153.7 465.9 160C465.9 165.5 470.8 169 478.3 169C489 169 496.7 163.2 496.7 155.3ZM579.1 124.3L569.5 134Q562.5 126.2 552.9 126.2C542.3 126.2 534.1 135.1 534.1 146.6C534.1 158.3 542.3 166.8 553.4 166.8Q563.1 166.8 570.4 158.4L579.9 167.6Q569.1 180.5 552.6 180.5C533.3 180.5 518.8 165.6 518.8 146.6S533.4 112.6 553.1 112.6Q569 112.6 579.1 124.3ZM587.6 85.6H602.6V122.7Q610.3 112.6 623.6 112.6C639.6 112.6 648.7 123.1 648.7 140.1V179H633.7V142.4C633.7 131.5 628.7 126.3 619.2 126.3C609.6 126.3 602.6 133.6 602.6 144.1V179H587.6Z"/><g transform="translate(229.5 0)"><path d="M215.6 151.7H166.2C168 161.5 175.5 167.1 186.2 167.1Q196.7 167.1 204.4 159L213.2 168Q202.6 180.5 185.3 180.5C165.5 180.5 151.2 166.2 151.2 146.7C151.2 127.6 165.2 112.6 184.3 112.6C203.9 112.6 216 127.8 216 146.9Q216 149.4 215.6 151.7ZM166.3 140.3H201.2C199.7 131 193.5 125.5 184.1 125.5C175.2 125.5 168 131 166.3 140.3Z"/></g></g></g><g transform="translate(0 -10)"><defs><mask id="face" maskUnits="userSpaceOnUse" x="0" y="0" width="800" height="250"><rect width="800" height="250" fill="white"/><g stroke="black" stroke-width="0" stroke-linejoin="round" fill="black"><path d="M255.2 77.4C269.8 77.4 272.6 97 283 100.2C288.5 101.9 292 105.5 292 111C292 116.8 287.3 121.5 281.5 121.5C275.7 121.5 271 116.8 271 111C271 106.7 273.2 102.6 271.4 99C269.7 95.7 267.4 93.6 265.4 94.2C262.9 95 262 98.4 262 100.6C262 103.2 266.4 105.3 266.4 109C266.4 113.7 262.6 117.5 257.9 117.5C253.2 117.5 249.4 113.7 249.4 109C249.4 104.7 253.3 102.6 253.3 100.2C253.3 97.4 252.1 94.1 249.6 94.1C246.7 94.1 243.7 97.9 241.8 101C240.5 103.1 241 104.6 241 108.1C241 113.95 236.25 118.7 230.4 118.7C224.55 118.7 219.8 113.95 219.8 108.1C219.8 103 222.9 99 227.6 97.6C236.4 95 238.8 77.4 255.2 77.4Z"/><g transform="translate(706 0) scale(-1 1)"><path d="M255.2 77.4C269.8 77.4 272.6 93 284.3 96.4C289.4 97.9 292.5 101.8 292.5 107.2C292.5 113 287.8 117.7 282 117.7C276.2 117.7 271.5 113 271.5 107.2C271.5 104.1 273 102.2 271.4 99.3C269.8 96.4 267 93.1 264.2 94.2C261.8 95.2 260.5 99.2 260.5 102.2C260.5 107.3 264.8 110.5 264.8 115.4C264.8 120.1 261 123.9 256.3 123.9C251.6 123.9 247.8 120.1 247.8 115.4C247.8 110.5 251.6 105.8 251.6 102C251.6 98.3 250.3 94.1 247.4 94.1C244.6 94.1 241.4 97.8 239.6 100.9C238.5 102.8 239.7 104.7 239.7 107.3C239.7 113.15 234.95 117.9 229.1 117.9C223.25 117.9 218.5 113.15 218.5 107.3C218.5 102.6 221.7 98.6 226.1 97.1C235.6 93.9 238.8 77.4 255.2 77.4Z"/></g></g></mask></defs><g fill="#5cbdfc" mask="url(#face)"><path d="M264.1 69C263.8 67 263.6 65 263.6 62.6C263.6 40.2 281.9 20.7 303.4 20.7C317.5 20.7 329 26.3 337.2 36.3Q355.8 32.2 374 36.3C382.2 26.1 393.4 20.7 407.6 20.7C430.1 20.7 448.3 40.4 448.3 62.6C448.3 67.5 447.8 72.5 443 74.4C434.5 77.5 432.5 87 423 89C414 91 414 103 405 103H373Q370 103 367 100C361 94 352 91.5 341.4 91.5H301H293Q285 91.5 280 86.5C275 82 273 77 267 74.8Q264.8 73.5 264.1 69Z"/></g><ellipse cx="299.8" cy="56.6" rx="21.1" ry="24.8" transform="rotate(21 299.8 56.6)" fill="#fff"/><ellipse cx="305.3" cy="52.4" rx="16.3" ry="20.4" transform="rotate(-8 305.3 52.4)" fill="#0b0c10"/><circle cx="302" cy="43.8" r="5.25" fill="white"/><g transform="translate(711.8 0) scale(-1 1)"><ellipse cx="299.8" cy="56.6" rx="21.1" ry="24.8" transform="rotate(21 299.8 56.6)" fill="#fff"/><ellipse cx="305.3" cy="52.4" rx="16.3" ry="20.4" transform="rotate(-8 305.3 52.4)" fill="#0b0c10"/><circle cx="302" cy="43.8" r="5.25" fill="white"/></g><g fill="#5cbdfc"><path d="M255.2 77.4C269.8 77.4 272.6 97 283 100.2C288.5 101.9 292 105.5 292 111C292 116.8 287.3 121.5 281.5 121.5C275.7 121.5 271 116.8 271 111C271 106.7 273.2 102.6 271.4 99C269.7 95.7 267.4 93.6 265.4 94.2C262.9 95 262 98.4 262 100.6C262 103.2 266.4 105.3 266.4 109C266.4 113.7 262.6 117.5 257.9 117.5C253.2 117.5 249.4 113.7 249.4 109C249.4 104.7 253.3 102.6 253.3 100.2C253.3 97.4 252.1 94.1 249.6 94.1C246.7 94.1 243.7 97.9 241.8 101C240.5 103.1 241 104.6 241 108.1C241 113.95 236.25 118.7 230.4 118.7C224.55 118.7 219.8 113.95 219.8 108.1C219.8 103 222.9 99 227.6 97.6C236.4 95 238.8 77.4 255.2 77.4Z"/><g transform="translate(706 0) scale(-1 1)"><path d="M255.2 77.4C269.8 77.4 272.6 93 284.3 96.4C289.4 97.9 292.5 101.8 292.5 107.2C292.5 113 287.8 117.7 282 117.7C276.2 117.7 271.5 113 271.5 107.2C271.5 104.1 273 102.2 271.4 99.3C269.8 96.4 267 93.1 264.2 94.2C261.8 95.2 260.5 99.2 260.5 102.2C260.5 107.3 264.8 110.5 264.8 115.4C264.8 120.1 261 123.9 256.3 123.9C251.6 123.9 247.8 120.1 247.8 115.4C247.8 110.5 251.6 105.8 251.6 102C251.6 98.3 250.3 94.1 247.4 94.1C244.6 94.1 241.4 97.8 239.6 100.9C238.5 102.8 239.7 104.7 239.7 107.3C239.7 113.15 234.95 117.9 229.1 117.9C223.25 117.9 218.5 113.15 218.5 107.3C218.5 102.6 221.7 98.6 226.1 97.1C235.6 93.9 238.8 77.4 255.2 77.4Z"/></g></g></g></svg>'

_STYLE = """
.finding textarea{display:block;width:100%;font:inherit;color:inherit;background:var(--raised);resize:vertical}
:root{color-scheme:dark;--ink:#e7e9ed;--muted:#a9adb8;--line:#2c2e34;--teal:#79caff;--panel:#17181c;--raised:#1d1e23}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#111215;font:14px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums}
main,header>div{max-width:1392px;padding:22px clamp(18px,4vw,60px);margin:auto;overflow-wrap:anywhere}
header{background:var(--panel);border-bottom:1px solid var(--line)}
header>div,.bar,.title,.filters,.row,.identity{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
header>div,.title,.row{justify-content:space-between}.brand{font-weight:750;font-size:19px;letter-spacing:-.4px}
.brand svg{display:block;width:126px;height:auto}header small{color:var(--muted)}
h1,h2,p{margin:0}h1{font-size:clamp(23px,3vw,29px);letter-spacing:-1px}h2{font-size:19px;letter-spacing:-.35px}
small,.sub{color:var(--muted);font-size:13px}.stats{display:grid;grid-template-columns:repeat(4,1fr);
gap:1px;background:var(--line);border:1px solid var(--line);border-radius:14px;overflow:hidden;margin:18px 0}
.stats div{background:var(--panel);padding:10px 18px}.stats strong{font-size:22px;display:block;font-variant-numeric:tabular-nums}
.panel,details{border:1px solid var(--line);background:var(--panel);border-radius:12px;margin:12px 0}
.panel{padding:18px 20px}summary{cursor:pointer;padding:16px 18px;font-weight:600;overflow-wrap:anywhere}
details[open]>summary{border-bottom:1px solid var(--line)}.body{padding:16px 20px;overflow-wrap:anywhere}
.tag{background:#292b31;color:#c9cdd5;font-size:12px;border-radius:6px;padding:3px 8px;display:inline-block;font-weight:650}
.high{background:#392921;color:#ffaf84}
.low{background:#1b3040;color:#91d5ff}
.critical,.failed,.error,.policy_failed,.triggered{background:#48222d;color:#ff9da7}
.partial,.incomplete,.medium,.blocked,.incomplete_constraints{background:#3e301e;color:#ffcd82}
.passed,.complete_for_inputs,.written{background:#103833;color:#77e4c6}
.row{padding:10px 0}.row+.row{border-top:1px solid var(--line)}
.bar>*,.row>*,.title>*{min-width:0}.project+.project,.project+.row{border-top:1px solid var(--line)}
.project{padding:5px 0}.proposal{border-left:3px solid var(--teal);padding-left:14px;margin:6px 0 16px}
.proposal p+p,.action+.action{margin-top:5px}
.action{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}
.action code{min-width:0}.action strong{font-size:13px;color:var(--teal)}
.decision{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:12px 0}
.decision div{background:var(--raised);padding:10px 14px;border-radius:8px}
.decision small{display:block;margin-bottom:4px}.decision code{font-size:15px;font-weight:600}
.source+.source{margin-top:12px;border-top:1px solid var(--line);padding-top:12px}
.source code{display:block;color:var(--muted)}
.label{font-size:12px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.7px;margin:14px 0 4px}
code,.mono{font:13px/1.6 ui-monospace,Consolas,monospace;overflow-wrap:anywhere;white-space:normal}
.path{margin:5px 0;padding:8px 12px;border-left:3px solid var(--teal);background:#10232d}
.identifiers{background:none;border:0;margin:4px 0;font-size:13px;color:var(--muted)}
.identifiers>summary{padding:3px 0;color:var(--teal)}
.reviewed-static{border-left:3px solid var(--teal);padding:0 12px 8px;overflow-wrap:anywhere}
.reviewed-static summary{padding:10px 0}.reviewed-static ol{padding-left:22px}.reviewed-static li{margin:6px 0}
.reviewed-static p{font-size:13px;color:var(--muted);margin-top:8px}
input,select,button{background:var(--raised);color:var(--ink);padding:7px 10px;border-radius:7px;border:1px solid #444750;font:inherit}
input{flex:1;min-width:190px}input::placeholder{color:var(--muted)}
:focus-visible{outline:2px solid var(--teal);outline-offset:-2px}
button{color:var(--teal);cursor:pointer}button:hover{background:#203343}
.filters{gap:8px;flex:1;max-width:810px}.section{margin-top:24px}summary .tag{margin:0 6px}
.filters label{display:flex;align-items:center;gap:8px;cursor:pointer}
#kev-only{flex:none;min-width:0;width:17px;height:17px;margin:0;accent-color:var(--teal)}
#risk-summary .sub,.risk-detail{margin-top:8px}.risk-detail{border-left:3px solid var(--line);padding-left:12px}
.finding[data-kev="listed"] .kev{background:#48222d;color:#ff9da7}
.watch-event,.unconfirmed-finding{display:grid;grid-template-columns:1fr 1.4fr;gap:12px}
.watch-event code,.unconfirmed-finding code{display:block}
.watch-event strong+.tag{margin-inline-start:.5rem}
.watch-event strong{color:var(--teal)}.watch-event[data-kind="mitigation_expired"] strong{color:#ffcd82}
.hint-versions{display:grid;grid-template-columns:auto 1fr;gap:3px 14px;margin:6px 0}
.hint-versions dt{font-size:13px;color:var(--muted)}.hint-versions dd{min-width:0;margin:0}
#watch-scope{max-width:84ch;margin-top:8px}#watch-unconfirmed .panel{border-left:4px solid #d3923e}
a{color:var(--teal)}header>div{padding-block:13px}
.overview{display:grid;grid-template-columns:1fr 2fr;gap:24px;margin:18px 0 12px;padding:16px 21px}
.overview>div+div{border-left:1px solid var(--line);padding-left:24px}
.overview h2,.technical>summary{font-size:15px}.overview strong{font-size:25px;line-height:1.35}
.overview svg{width:100%;height:8px;display:block;margin:13px 0;border-radius:4px;background:var(--line)}
.breakdown{display:flex;flex-wrap:wrap;gap:4px 20px;font-size:13px;color:var(--muted)}
.breakdown b{margin-left:4px;color:var(--ink)}
.breakdown span::before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--dot)}
.next{margin:12px 0;color:#c8ccd5}.next b{color:var(--teal)}
.review-panels{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.review-panels>details{margin:0}.review-panels>details[open]{grid-column:1/-1}
.review-panels>details>summary{position:relative;list-style:none;padding:10px 15px 10px 33px}
.review-panels>details>summary::before{content:"";position:absolute;left:15px;top:17px;border-color:var(--teal)}
.review-panels>details>summary>span{display:block;color:var(--muted);font-size:13px;font-weight:400}
.technical>summary::marker{color:var(--teal)}
.review-panels summary:hover,.technical>summary:hover{color:var(--teal)}
.findings-title{padding:16px 0 10px;gap:12px}
@media(min-width:901px) and (min-height:600px){
.findings-head{position:sticky;top:0;z-index:1;background:#111215}
.finding,.finding>summary{scroll-margin-top:175px}
}
.findings-title h2{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
#count{font-weight:400;letter-spacing:0}
.columns,.finding>summary{display:grid;align-items:center;gap:14px;padding:10px 16px;
grid-template-columns:10px minmax(0,1.4fr) minmax(0,.82fr) minmax(0,1.3fr) minmax(0,.88fr) 100px minmax(0,.83fr)}
.columns{color:var(--muted);font-size:13px;font-weight:550;background:var(--raised);border-radius:9px 9px 0 0}
.columns::before,.finding>summary::before{content:""}
.finding{border:0;border-bottom:1px solid var(--line);border-radius:0;margin:0}
.finding>summary{list-style:none;font-weight:400;min-height:48px}
.review-panels>details>summary::-webkit-details-marker,.finding>summary::-webkit-details-marker{display:none}
.review-panels>details>summary::before,.finding>summary::before{width:7px;height:7px;border-style:solid;border-width:0 1.5px 1.5px 0;transform:rotate(-45deg)}
.finding>summary::before{border-color:var(--muted)}
.review-panels>details[open]>summary::before,.finding[open]>summary::before{transform:rotate(45deg);border-color:var(--teal)}
.finding>summary:hover{background:#202227}
.finding[open]>summary{background:#1c2b36}.finding>.body{padding-left:40px;background:#141519}
.finding>summary .tag{justify-self:start;margin:0}
.finding>summary .advisory{color:var(--teal);font-size:13px;font-weight:500}
.advisory .tag{display:block;width:fit-content;margin-top:3px}
.relation,.fix{color:#bdc2cc;font-size:13px}.fix.available{color:#79d9bc}
.scope{display:block;color:var(--muted);margin:4px 0 10px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.findings-note{margin-top:12px}
.technical{margin-top:24px}.technical>.panel{border:0;margin:0}.technical>summary{color:var(--teal)}
footer{padding:25px 0;font-size:13px;color:var(--muted)}[hidden]{display:none}
@media(max-width:900px){
.decision{gap:6px}.filters{flex-basis:100%;max-width:none}.review-panels,.overview{grid-template-columns:1fr;gap:8px}
.overview>div+div{border:0;padding:0}.overview>div:first-child{display:flex;flex-wrap:wrap;gap:4px 10px;align-items:center}
.overview svg{margin:7px 0}.columns{display:none}
.finding>summary{grid-template-columns:10px minmax(0,1fr) minmax(0,1fr) auto;gap:6px 12px;padding:12px}
.finding>summary::before{grid-row:1/3}
.finding>summary>.tag{grid-area:1/4;justify-self:end}.advisory{grid-column:2}
.fix{justify-self:end}.fix .sr{position:static;clip-path:none}.finding>.body{padding:14px}
}
@media(max-width:640px){.stats{grid-template-columns:1fr 1fr}.stats div{padding:12px}
main,header>div{padding:14px}.filters{display:grid;grid-template-columns:1fr 1fr}.filters>*{min-width:0;width:100%}
.filters input[type=search],.filters label{grid-column:1/-1}.body,summary,.panel{padding:12px}
.finding>summary{grid-template-columns:8px minmax(0,1fr) minmax(0,auto);gap:4px 9px}
.finding>summary::before{grid-row:1/4}.finding>summary>.tag{grid-area:1/3}.finding>summary>code{grid-area:2/2}
.advisory{grid-column:2}.relation{grid-area:2/3;justify-self:end}.fix{grid-area:3/3}
.decision,.watch-event,.unconfirmed-finding{grid-template-columns:1fr;gap:5px}.action{gap:4px}.action strong{width:100%}
.proposal{padding-left:10px}.bar,.row{gap:8px}.tag{max-width:100%}}
"""
_SCRIPT = """
const search = document.getElementById('search');
const level = document.getElementById('level');
const relation = document.getElementById('relation');
const usage = document.getElementById('usage');
const fix = document.getElementById('fix');
const kevOnly = document.getElementById('kev-only');
const cards = Array.from(document.querySelectorAll('.finding'), card => ({
  card, text: card.textContent.slice(0, card.textContent.length - (card.querySelector('.note')?.textContent.length || 0)).toLowerCase()
}));
const blocker = document.getElementById('first-blocker');
const jumpBlocker = document.getElementById('jump-blocker');
if (jumpBlocker && blocker) {
  blocker.querySelector('a[href="#scan-decision"]').addEventListener('click', event => {
    event.preventDefault();
    document.getElementById('scan-decision').focus();
  });
  jumpBlocker.addEventListener('click', event => {
    event.preventDefault();
    const msg = document.getElementById('jump-message');
    msg.textContent = blocker.hidden ? 'First blocker is filtered out. Clear filters to inspect it.' : '';
    if (blocker.hidden) return;
    blocker.open = true;
    blocker.querySelector('summary').focus();
  });
}
function filter(){
  if (jumpBlocker) document.getElementById('jump-message').textContent = '';
  let count = 0;
  const query = search.value.toLowerCase().trim();
  for(const {card, text} of cards){
    const show = (!level.value || card.dataset.level===level.value) && text.includes(query)
      && (!relation.value || card.dataset.relation===relation.value)
      && (!usage.value || card.dataset.usage===usage.value)
      && (!fix.value || card.dataset.fix===fix.value)
      && (!kevOnly || !kevOnly.checked || card.dataset.kev==='listed');
    card.hidden = !show;
    if(show) count++;
  }
  document.getElementById('count').textContent = count + ' of ' + cards.length + ' shown';
  document.getElementById('no-match').hidden = count !== 0;
}
if(search && level){
  const jump = document.getElementById('next-installation');
  if(jump){
    let last = -1;
    jump.addEventListener('click', () => {
      const visible = cards.filter(({card}) => !card.hidden && card.querySelector('.selected-path'));
      document.getElementById('jump-status').textContent = visible.length ? '' : 'No matching installation visible. Check filters or the findings limit.';
      if(!visible.length) return;
      last = (last + 1) % visible.length;
      const row = visible[last].card;
      row.open = true;
      row.querySelector('summary').focus();
    });
    jump.hidden = false;
  }
  search.addEventListener('input', filter);
  for(const select of [level, relation, fix, usage]) select.addEventListener('change', filter);
  document.getElementById('clear').addEventListener('click', () => {
    search.value = level.value = relation.value = usage.value = fix.value = '';
    if(kevOnly) kevOnly.checked = false;
    filter();
    search.focus();
  });
  document.querySelector('.filters').hidden = false;
  if(kevOnly) kevOnly.addEventListener('change', filter);
  filter();
}
"""


def wordpress_summary(counts):
    """Keep the approval denominator separate from counts of selected extensions."""
    return (f"WordPress · {counts['approved']} of {counts['records']} extensions approved · "
            f"Plugins {counts['plugins']} · Themes {counts['themes']} · Inactive {counts['inactive']} · "
            f"Roots {counts['roots']} · Links {counts['edges']} · Unresolved {counts['missing']} · "
            f"Without a root path {counts['unrooted']}")


def _text(value, limit=512):
    plain = str(value if value is not None else "unknown")
    return html.escape(plain[:limit] + ("…" if len(plain) > limit else ""))


def _words(value):
    return _text(value).replace("_", " ")


def _tag(value):
    key = str(value).lower()
    style = key if key in {"high", "critical", "failed", "error", "policy_failed", "triggered", "partial", "incomplete",
                           "low", "medium", "blocked", "incomplete_constraints", "passed", "complete_for_inputs",
                           "written", "metadata_only"} else "neutral"
    return f'<span class="tag {style}">{_words(value)}</span>'


def _hash(content):
    return base64.b64encode(hashlib.sha256(content.encode()).digest()).decode()


def _sources(summary, *, risk_sources=None):
    parts = ['<details class="sources"><summary>Data sources</summary><div class="body">']
    for purpose, key, source in [("Advisories", "", summary.get("advisories", {})),
                                 *(("Releases", k, item) for k, item in summary.get("releases", {}).items())]:
        name = source.get("source", key)
        label = {"osv": "OSV", "pypi": "PyPI", "vdb": "VDB", "npm": "npm",
                 "purl": "Local PURL catalog",
                 "cargo": "crates.io", "go": "Go modules", "maven": "Maven repository",
                 "nuget": "NuGet repository", "packagist": "Packagist"}.get(name, "Unknown")
        parts.append(f'<div class="source"><strong>{purpose} · {label}</strong> {_tag(source.get("mode"))}')
        if source.get("update"):
            parts.append(' Database refresh ' + _tag(source["update"]))
        if "records" in source:
            parts.append(f' · {_text(source["records"])} records')
        if name == "go" and source.get("mode") == "public_proxy" and "modules" in source:
            parts.append(f' · {_text(source["modules"])} releases checked with the Go proxy and checksum database')
        if "snapshot_time" in source or source.get("mode") == "snapshot":
            parts.append(f'<p>Snapshot date · {_text(source.get("snapshot_time") or "unavailable")}</p>')
        if source.get("sha256"):
            parts.append(f'<code>SHA-256 · {_text(source["sha256"])}</code>')
        parts.append('</div>')
    for key, label in (("kev", "CISA KEV"), ("epss", "FIRST EPSS")):
        if source := (risk_sources or {}).get(key):
            parts.append(f'<div class="source"><strong>{label}</strong> · {_text(source.get("records"))} records'
                         f'<p>Snapshot date · {_text(source.get("date"))} · Age in days · {_text(source.get("age_days"))}'
                         f' · Version · {_text(source.get("version"))}</p>'
                         f'<code>SHA-256 · {_text(source.get("sha256"))}</code></div>')
    return "".join(parts) + '</div></details>'


def _artifact(output, directory, name):
    """Only read small, regular files from this run's generated project directories."""
    if not re.fullmatch(r"project-[0-9]{4,}", directory):
        return None
    path = output / directory / name
    try:
        check_path(path)
        if path.is_file() and path.stat().st_size <= _ARTIFACT_BYTES:
            with path.open("rb") as stream:
                raw = stream.read(_ARTIFACT_BYTES + 1)
            if len(raw) <= _ARTIFACT_BYTES:
                result = json.loads(raw)
                if isinstance(result, list if name == "open-risks.json" else dict):
                    return result
    except (OSError, ValueError, RecursionError):
        pass
    return None


def _reasons(values):
    return ", ".join(_words(item) for item in values[:10]) + ("…" if len(values) > 10 else "")


def _attempts(evidence):
    if "parent_search" in evidence or evidence.get("strategy") == "parent_upgrade":
        title, search = "Parent upgrade", evidence.get("parent_search", evidence)
    elif "alternative_search" in evidence or "attempts" in evidence:
        title, search = "Compatible release search", evidence.get("alternative_search", evidence)
    else:
        return ""
    notes = [f'<strong>{title}</strong> · Attempts {_text(search.get("attempts"))}']
    blocked = [search["reason"]] if search.get("reason") else []
    if search is not evidence:
        for action in search.get("actions", [])[:10]:
            blocked.extend(action.get("reasons", [])[:10])
    if blocked:
        notes.append(_reasons(list(dict.fromkeys(blocked))))
    counts = Counter(search.get("rejected", {}))
    counts.update(item["reason"] for item in search.get("rejections", []))
    if counts:
        notes.append("Rejected · " + ", ".join(f"{_words(k)} × {_text(v)}" for k, v in counts.most_common(10)))
    return '<p class="search">' + " · ".join(notes) + '</p>'


def _proposed(action, eligible):
    return eligible and action.get("status") == "proposed" and bool(action.get("target_purl"))


def _proposal(evidence, eligible):
    parts = ['<div class="proposal">']
    if search := evidence.get("registry_search"):
        detail = "Limited release window" if search.get("truncated") else "Registry metadata"
        parts.append(f'<p>{detail} · Requests {_text(search.get("network_requests", search.get("requests")))}'
                     f' · Cache hits {_text(search.get("cache_hits", 0))}</p>')
        if search.get("reason"):
            parts.append(f'<p>{_words(search["reason"])}</p>')
    if evidence.get("verification") == "metadata_only":
        if evidence.get("declared_hashes_verified") is True:
            parts.append('<p>All declared SHA-256 hashes matched, but the project checks did not pass.</p>')
        else:
            parts.append('<p>Release checks ' + _tag("metadata_only") + ' · Package archives were not verified.</p>')
        if evidence.get("strategy") == "hashed_python_pins" and evidence.get("status") == "requires_wheel_validation":
            parts.append('<p>Preview only. The version and SHA-256 must change together. '
                         'Use <code>--verify-python</code> to check both sets of wheel files and run the tests.</p>')
        if evidence.get("strategy") == "pnpm_frozen_graph" and evidence.get("status") == "proposed":
            parts.append('<p>pnpm · Checked the root manifest, all incoming version ranges and SHA-512 '
                         'metadata. The dependency graph is unchanged. '
                         f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
            if not eligible:
                parts.append('<p>Run the built-in pnpm project checker with <code>--verify-node</code> '
                             'or a trusted <code>--verify-image</code> before writing the lockfile.</p>')
        if evidence.get("transitive_resolution") == "uv_offline":
            parts.append('<p>uv checked both lock files offline. One package version changed. '
                         f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
    elif evidence.get("verification") == "verified_wheels":
        parts.append('<p>Verified wheel hashes and resolved dependencies offline with pip for both runs.</p>')
        if evidence.get("declared_hashes_verified") is True:
            parts.append('<p>All declared SHA-256 hashes matched the original and updated wheels.</p>')
    elif evidence.get("verification") == "verified_tarballs":
        if evidence.get("transitive_resolution") == "pnpm_frozen_install":
            parts.append('<p>Verified SHA-512 archives and tested both frozen installs using '
                         'pnpm 11.25.0 in isolated Node containers.</p>')
        else:
            parts.append('<p>Verified SHA-512 archives and reconstructed both npm trees at the locked paths.</p>')
    elif evidence.get("verification") == "verified_maven_archives":
        pin = ("Set the transitive version in <code>dependencyManagement</code>"
               if evidence.get("strategy") == "maven_transitive_management" else "Update the direct version")
        parts.append(f'<p>Maven · {pin} in <code>pom.xml</code>.</p>'
                     f'<p>Matched SHA-256 for {_text(evidence.get("packages_checked"))} POM and JAR pairs, '
                     'including the candidate. Dependency edges unchanged. '
                     f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
        if not eligible:
            parts.append('<p>Check both builds and their tests in a trusted <code>--verify-image</code> '
                         'before applying the change.</p>')
    elif evidence.get("verification") in ("verified_composer_archives", "verified_gem_archives", "verified_pub_archives",
                                          "verified_yarn_archives"):
        gem = evidence["verification"] == "verified_gem_archives"
        label, lock = ("Bundler", "Gemfile.lock") if gem else ("Composer", "composer.lock")
        if evidence["verification"] == "verified_yarn_archives":
            label, lock = "Yarn Classic", "yarn.lock"
            parts.append(f'<p>Yarn {_text(evidence["yarn_version"])} · Node {_text(evidence["node_version"])} · '
                         'Checked grouped selectors and SHA-512 integrity. Yarn received anonymous metadata only.</p>')
        if evidence["verification"] == "verified_pub_archives":
            label, lock = "Dart Pub", "pubspec.lock"
            parts.append(f'<p>Dart {_text(evidence["dart_version"])} · Public pub.dev releases only. '
                         'The resolved parent graph is recorded in proposal.json.</p>')
        parts.append(f'<p>{label} · Verified SHA-256 archives for {_text(evidence["packages_checked"])} installed '
                     'packages and the candidate. Both graphs resolved offline with unchanged requirements.</p>'
                     f'<p>Parent constraints checked · {_text(evidence["incoming_requirements"])} · '
                     f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
        if gem:
            parts.append(f'<p>Ruby {_text(evidence["ruby_version"])} · RubyGems {_text(evidence["rubygems_version"])}'
                         ' · Pure Ruby packages only.</p>')
        if not eligible:
            parts.append('<p>Check both locked projects with a trusted <code>--verify-image</code> '
                         f'before changing <code>{lock}</code>.</p>')
    elif evidence.get("verification") == "verified_nuget_archives":
        pin = ("Promote a transitive package to an exact direct reference"
               if evidence.get("strategy") == "nuget_transitive_pin" else "Update an exact direct reference")
        parts.append(f'<p>NuGet · {pin} in <code>{_text(evidence.get("project"))}</code> and refresh '
                     '<code>packages.lock.json</code>.</p>'
                     f'<p>Verified SHA-512 archives for {_text(evidence.get("packages_checked"))} installed '
                     f'packages and the candidate. Parent constraints checked · {_text(evidence.get("incoming_requirements"))}. '
                     f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
        if not eligible:
            parts.append('<p>Check locked restores and tests in a trusted <code>--verify-image</code> '
                         'before applying both files.</p>')
    elif evidence.get("verification") == "verified_go_artifacts":
        checks = evidence.get("module_checks", {})
        parts.append(f'<p>Verified Go archives and module files · {_text(evidence.get("archives_checked"))} releases. '
                     f'Direct modules {_text(checks.get("direct"))} · Indirect {_text(checks.get("indirect"))} · '
                     f'New checksums {_text(checks.get("sums_added"))}. '
                     f'Project tests {_tag(evidence.get("project_tests", "not_run"))}</p>')
        if evidence.get("project_tests", "not_run") == "not_run":
            parts.append('<p>Use <code>--verify-go</code> to check module selection and compare '
                         'the test suite with the same approved local modules before applying.</p>')
    if evidence.get("reason") or evidence.get("kind"):
        parts.append(f'<p>Update stopped · {_words(evidence.get("reason") or evidence["kind"])}</p>')
    direct = evidence.get("direct_reasons", [])
    if evidence.get("direct_reason"):
        direct = [evidence["direct_reason"]]
    if direct:
        parts.append('<p>Direct update blocked · ' + _reasons(direct) + '</p>')
    parts.append(_attempts(evidence))
    constraints = evidence.get("constraints", {})
    for key in ("missing_requires_dist", "unresolved_dependencies"):
        if constraints.get(key):
            parts.append(f'<p>Incomplete constraints · {_words(key)} ({len(constraints[key])})</p>')
    actions = evidence.get("actions", [])
    for action in actions[:30]:
        role = "Parent" if action.get("role") == "parent" else "Dependency"
        parts.append(f'<div class="action"><strong>{role}</strong><code>{_text(action.get("purl"))}</code>')
        if _proposed(action, eligible):
            parts.append(f' → <code class="target">{_text(action["target_purl"])}</code>')
            if action.get("locations"):
                parts.append(f'<small>Installations · {len(action["locations"])}</small>')
            if evidence.get("strategy") == "unchanged_npm_dependencies":
                parts.append(f'<small>Unchanged child requirements · {_text(action["dependency_count"])}. '
                             'All installation paths preserved.</small>')
        elif action.get("status") == "proposed" and (
                evidence.get("transitive_resolution") in ("uv_offline", "closed_go_requirements")
                or evidence.get("status") == "requires_wheel_validation"
                or evidence.get("strategy") in ("pnpm_frozen_graph", "nuget_direct_pin", "nuget_transitive_pin",
                                                "maven_direct_pin", "maven_transitive_management",
                                                "composer_locked_patch", "bundler_locked_patch", "pub_locked_patch",
                                                "yarn_locked_patch")):
            parts.append(f' → <code>{_text(action["target_purl"])}</code> ' + _tag("preview"))
        else:
            reasons = action.get("reasons", [])
            parts.append(_tag("blocked") + (" " + _reasons(reasons) if reasons else ""))
        parts.append('</div>')
    if len(actions) > 30:
        parts.append('<p>Showing 30 changes. See proposal.json for all decisions.</p>')
    rescan = evidence.get("rescan")
    if rescan and rescan.get("status") == "blocked":
        reason = ("Proposed graph incomplete. Resolve the missing dependency links and rescan before delivery."
                  if rescan.get("reason") == "proposed_graph_incomplete" else "Review the blocked rescan.")
        parts.append(f'<p class="rescan">Proposed inventory rescan {_tag("blocked")} {reason}</p>')
    elif rescan:
        parts.append(f'<p class="rescan">Proposed inventory rescan {_tag(rescan["status"])}'
                     f' · {_text(rescan["versions_checked"])} versions checked'
                     f' · {len(rescan["removed"])} matches removed · {len(rescan["remaining"])} remaining</p>')
    elif actions:
        parts.append('<p class="rescan">Proposed inventory rescan ' + _tag("not_run") + '</p>')
    return "".join(parts) + '</div>'


def _actions_inventory(data):
    counts = data["counts"]
    refs = data["references"]
    parts = [f'<p>GitHub Actions · {len(refs)} declarations · {_text(counts["approved"])} approved · '
             f'{_text(counts["unapproved"])} unapproved commits · {_text(counts["mutable"])} mutable references. '
             'Job execution and remote dependencies were not checked.</p>']
    if not data["approval_sha256"]:
        parts.append('<p>Supply <code>--actions-releases</code> and OSV data to check public releases.</p>')
    if refs:
        parts.append('<details><summary>Inspect action references</summary><ol>')
        for item in refs[:50]:
            repository = item["repository"] or ""
            if item["subpath"]:
                repository += "/" + item["subpath"]
            if item["commit"]:
                repository += "@" + item["commit"]
            state = "approved" if item["version"] else "unapproved" if item["state"] == "pinned" else item["state"]
            version = f' · Release {_text(item["version"])}' if item["version"] else ""
            parts.append(f'<li>Line {_text(item["line"])} · {_text(item["kind"])} · {_tag(state)}{version}'
                         f' <code>{_text(repository, 500)}</code></li>')
        parts.append('</ol></details>')
        if len(refs) > 50:
            parts.append(f'<p>See summary.json for {len(refs) - 50} additional declarations.</p>')
    return "".join(parts)


def _risk_key(name, purl, advisory):
    from scripts.mitigations import _identifier
    return name, purl, _identifier(advisory) or advisory


def _link_risks(name, items, risks):
    seen = set()
    for item in items:
        for advisory in (item["advisory"], *item["aliases"]):
            key = _risk_key(name, item["purl"], advisory)
            if key in risks:
                risks[key] = None if key in seen else item
                seen.add(key)


def _project(output, project, applied, risks, proposals, *, recheck=False, assets=None):
    name = project["manifest"]
    reasons = project.get("inventory_reasons", []) + project.get("lookup_issues", [])
    update = project.get("update", "failed")
    status = (f'{_text(project.get("versions_checked"))} versions checked' if recheck else
              f'{_tag(update)} {_tag("written" if name in applied else "not_written")}')
    parts = [f'<article class="project"><div class="row"><div><code>{_text(name)}</code>'
             f'<p class="sub">{_reasons(reasons)}</p></div>'
             f'<div>{_tag(project.get("completeness", "error"))} {status}</div></div>']
    if project.get("status") == "scanned":
        if not recheck and project.get("findings"):
            from scripts.auto_links import _PYTHON_LOCKS

            provider = project.get("provider")
            supported = (provider in ("npm", "pnpm", "yarn", "pinned_requirements")
                         or provider in _PYTHON_LOCKS or (provider == "go-list" and "go_calls" in project))
            if not supported:
                parts.append("<p>Automatic import-call assessment skipped. No matching adapter for this input. "
                             "Review the dependency path and check application entry points against the advisory. "
                             "Any separately reviewed evidence remains available in the finding.</p>")
        if project.get("entrypoint_discovery", {}).get("mode") == "automatic":
            parts.append('<p>Automatic entry point discovery · Static evidence is scoped to the selected entry. '
                         'Runtime conditions remain unverified.</p>')
        if graph := project.get("composer_graph"):
            parts.append(f'<p>Composer requirements · {_text(graph["direct"])} direct · '
                         f'{_text(graph["transitive"])} transitive · '
                         f'{_text(graph["development"])} development packages. '
                         'The PHP environment and installed packages were not checked.</p>')
        if resolved := project.get("resolution_graph"):
            source = {"maven-tree": "Maven dependency tree", "maven-repository": "Local Maven repository",
                      "nuget-assets": "NuGet restore"}.get(project["provider"], "Dependency tree")
            note = ("Modeled from local POMs. Check both versions in your build."
                    if project["provider"] == "maven-repository"
                    else "Build export only. Check that it matches the intended build.")
            targets = f' · {_text(resolved["targets"])} targets' if "targets" in resolved else ""
            parts.append(f'<p>{source}{targets} · {_text(resolved["direct"])} direct · '
                         f'{_text(resolved["transitive"])} transitive · '
                         f'{_text(resolved["disconnected"])} unlinked. {note}</p>')
        if imports := project.get("go_imports"):
            parts.append(f'<p>Go imports · {_text(imports["modules"])} modules · '
                         f'{_text(imports["connected_packages"])} of {_text(imports["external_packages"])} '
                         f'external packages linked · {_text(imports["missing_imports"])} missing imports</p>')
        if actions := project.get("actions_inventory"):
            parts.append(_actions_inventory(actions))
        if counts := project.get("purl_counts"):
            parts.append(f'<p>Approved inventory · {_text(counts["approved"])} of {_text(counts["components"])} '
                         f'components approved · {_text(counts["roots"])} roots · {_text(counts["edges"])} links · '
                         f'{_text(counts["missing"])} missing links · {_text(counts["undeclared"])} '
                         'dependency lists unavailable</p>')
            if "purl_build" not in project:
                parts.append('<p>Supply <code>--purl-build</code> and <code>--offline --purl-advisories</code> '
                             'to check approved versions.</p>')
        if counts := project.get("shards_counts"):
            parts.append(f'<p>Crystal · Shards · {_text(counts["approved"])} of {_text(counts["locked"])} entries approved · '
                         f'{_text(counts["roots"])} production roots · {_text(counts["edges"])} parent links · '
                         f'{_text(counts["missing"])} unresolved dependencies · {_text(counts["local"])} local entries · '
                         f'{_text(counts["development"])} development roots excluded</p>')
            if "shards_build" not in project:
                parts.append('<p>Supply <code>--shards-build</code> and <code>--offline --purl-advisories</code> '
                             'to check approved GitHub commits and production paths.</p>')
        if counts := project.get("zig_counts"):
            parts.append(f'<p>Zig · {_text(counts["approved"])} approved source commits · {_text(counts["roots"])} roots · '
                         f'{_text(counts["edges"])} parent links · {_text(counts["aliases"])} selected aliases · '
                         f'{_text(counts["missing"])} unresolved declarations including {_text(counts["local"])} local · '
                         f'{_text(counts["skipped_lazy"])} of {_text(counts["lazy"])} lazy dependencies skipped</p>')
            if "zig_build" not in project:
                parts.append('<p>Supply <code>--zig-build</code>, <code>--zig-archives</code> and '
                             '<code>--offline --purl-advisories</code> to check selected GitHub commits.</p>')
        if counts := project.get("luarocks_counts"):
            parts.append(f'<p>Lua · LuaRocks · {_text(counts["approved"])} of {_text(counts["locked"])} entries approved · '
                         f'{_text(counts["runtime"])} runtime · {_text(counts["build"])} build · '
                         f'{_text(counts["test"])} test · {_text(counts["interpreter"])} interpreter entries · '
                         f'{_text(counts["roots"])} roots · {_text(counts["edges"])} reviewed edges · '
                         f'{_text(counts["missing"])} unresolved requirements · '
                         f'{_text(counts["undeclared"])} missing dependency lists</p>')
            if "luarocks_build" not in project:
                parts.append('<p>Supply <code>--luarocks-build</code> and <code>--offline --purl-advisories</code> '
                             'to check approved public releases. The lock alone does not establish parent links.</p>')
            if calls := project.get("lua_calls"):
                parts.append(f'<p>Lua {_text(calls["lua_version"])} · {_tag(calls["status"])} · '
                             f'{_text(calls["visited"])} functions visited</p>')
        if counts := project.get("carton_counts"):
            parts.append(f'<p>Perl · Carton · {_text(counts["approved"])} of {_text(counts["distributions"])} '
                         f'distributions approved · {_text(counts["provided"])} modules provided · '
                         f'{_text(counts["requirements"])} requirements · {_text(counts["roots"])} roots · '
                         f'{_text(counts["edges"])} links · {_text(counts["missing"])} unresolved requirements</p>')
            if "carton_build" not in project:
                parts.append('<p>Supply <code>--carton-build</code> and <code>--offline --purl-advisories</code> '
                             'to check approved distributions.</p>')
        if counts := project.get("cocoapods_counts"):
            parts.append(f'<p>CocoaPods · {_text(counts["approved"])} of {_text(counts["specs"])} specs approved · '
                         f'{_text(counts["subspecs"])} subspecs · {_text(counts["external"])} external specs · '
                         f'{_text(counts["roots"])} roots · {_text(counts["edges"])} links · '
                         f'{_text(counts["missing"])} omitted links · '
                         f'{_text(counts["unverified"])} unverified constraints</p>')
            if "cocoapods_build" not in project:
                parts.append('<p>Supply <code>--cocoapods-build</code> and <code>--offline --purl-advisories</code> '
                             'to check approved specs.</p>')
        adapter = project.get("provider")
        if adapter in OS_EXPORTS and (counts := project.get(adapter + "_counts")):
            release = project.get(adapter + "_build", {}).get("release", "unverified")
            installed = counts.get("installed", counts["records"])
            distro = OS_EXPORTS[adapter]
            parts.append(f'<p>{distro} {_text(release)} · {_text(counts["approved"])} of {_text(installed)} '
                         f'installed binaries approved · {_text(counts["roots"])} roots · {_text(counts["edges"])} links · '
                         f'{_text(counts["missing"])} missing · {_text(counts["ambiguous"])} ambiguous · '
                         f'{_text(counts["unrooted"])} without a root path.</p>')
            if adapter + "_build" in project:
                parts.append('<p>Source advisories alone cannot confirm affected binary contents or runtime use.</p>')
            else:
                parts.append(f'<p>Supply <code>--{adapter}-build</code> to check approved {distro} sources.</p>')
        if counts := project.get("wordpress_counts"):
            parts.append(f'<p>{_text(wordpress_summary(counts))}</p>')
            if "wordpress_build" in project:
                parts.append('<p>Inactive extensions are included. Activation status cannot establish runtime use.</p>')
            else:
                parts.append('<p>Supply <code>--wordpress-build</code> to check approved WordPress.org releases.</p>')
        if counts := project.get("gleam_counts"):
            parts.append(f'<p>Gleam · Hex · {_text(counts["approved"])} of {_text(counts["entries"])} '
                         f'packages approved · {_text(counts["main_roots"])} main roots · '
                         f'{_text(counts["dev_roots"])} development roots · {_text(counts["edges"])} links · '
                         f'{_text(counts["missing_roots"])} missing roots · '
                         f'{_text(counts["missing_edges"])} missing links · '
                         f'{_text(counts["unrooted"])} without an approved path</p>')
            if "gleam_build" not in project:
                parts.append('<p>Supply <code>--gleam-build</code> to check public Hex releases and their parents.</p>')
            elif calls := project.get("gleam_calls"):
                parts.append(f'<p>Gleam {_text(calls["gleam_version"])} on OTP 27 · {_tag(calls["status"])} · '
                             f'{len(calls["modules"])} BEAM modules · {_text(calls["visited"])} functions visited</p>')
            else:
                parts.append('<p>Package requirements in the lock list names only. Installation is unverified.</p>')
        if counts := project.get("deno_counts"):
            parts.append(f'<p>Deno · {_text(counts["approved"])} of {_text(counts["npm"])} npm instances approved · '
                         f'{_text(counts["roots"])} roots · {_text(counts["edges"])} required links · '
                         f'{_text(counts["aliases"])} aliases · {_text(counts["peers"])} peer contexts</p>')
            parts.append(f'<p>{_text(counts["missing"])} unresolved links · {_text(counts["optional"])} optional links · '
                         f'{_text(counts["jsr"])} JSR packages · {_text(counts["remote"])} remote entries · '
                         f'{_text(counts["redirects"])} redirects outside the graph</p>')
            if "deno_build" not in project:
                parts.append('<p>Supply <code>--deno-build</code> to check approved public npm versions.</p>')
            elif calls := project.get("deno_calls"):
                parts.append(f'<p>Deno {_text(calls["deno_version"])} · {_tag(calls["status"])} · '
                             f'{len(calls["modules"])} ESM modules · {_text(calls["visited"])} bindings visited</p>')
        if counts := project.get("opam_counts"):
            parts.append(f'<p>OCaml · opam · {_text(counts["approved"])} of {_text(counts["installed"])} installed '
                         f'entries approved · {_text(counts["pinned"])} pins excluded · '
                         f'{_text(counts["approved_compiler"])} of {_text(counts["compiler"])} compiler packages approved</p>')
            if "opam_build" in project:
                parts.append(f'<p>{_text(counts["approved_roots"])} approved switch roots · '
                             f'{_text(counts["edges"])} approved links. A switch root identifies an explicit '
                             'selection. Application use remains unknown.</p>')
            else:
                parts.append('<p>Supply <code>--opam-build</code> to check approved public versions.</p>')
            if calls := project.get("ocaml_calls"):
                parts.append(f'<p>OCaml {_text(calls["ocaml_version"])} · {_tag(calls["status"])} · '
                             f'{len(calls["modules"])} typed units · {_text(calls["visited"])} bindings visited</p>')
        if counts := project.get("cabal_counts"):
            parts.append(f'<p>Haskell · Cabal · {_text(counts["approved"])} Hackage units of '
                         f'{_text(counts["units"])} total · {_text(counts["pre_existing"])} pre-existing · '
                         f'{_text(counts["local"])} local · {_text(counts["missing_edges"])} missing links</p>')
            if build := project.get("cabal_build"):
                parts.append(f'<p>{_text(build["compiler_id"])} · {_text(build["os"])} / {_text(build["arch"])} · '
                             f'{_text(counts["roots"])} selected roots · {_text(counts["setup"])} setup links · '
                             f'{_text(counts["tools"])} executable links</p>')
            else:
                parts.append('<p>Supply <code>--cabal-build</code> to check approved Hackage units.</p>')
            if calls := project.get("haskell_calls"):
                parts.append(f'<p>Haskell · GHC Core · {_tag(calls["status"])} · '
                             f'{len(calls["modules"])} selected modules · {_text(calls["visited"])} functions visited</p>')
        if counts := project.get("julia_counts"):
            parts.append(f'<p>Julia · {_text(counts["approved"])} of {_text(counts["entries"])} entries '
                         f'approved from General · {_text(counts["roots"])} direct packages · '
                         f'{_text(counts["edges"])} required links · {_text(counts["missing_roots"])} missing roots · '
                         f'{_text(counts["missing_edges"])} missing links</p>')
            parts.append(f'<p>{_text(counts["weak"])} weak dependencies · {_text(counts["extensions"])} extensions. '
                         'The manifest cannot prove which code runs.</p>')
            if "julia_build" not in project:
                parts.append('<p>Supply <code>--julia-build</code> to check approved public versions.</p>')
            if calls := project.get("julia_calls"):
                parts.append(f'<p>Julia {_text(calls["julia_version"])} · {_tag(calls["status"])} · '
                             f'{len(calls["units"])} selected modules · {_text(calls["visited"])} methods visited</p>')
        if counts := project.get("renv_counts"):
            roots = project.get("renv_build", {}).get("roots", [])
            sources = "CRAN"
            if bioc := project.get("renv_build", {}).get("bioconductor"):
                sources = (f'CRAN ({counts["public"] - bioc["packages"]}) and '
                           f'Bioconductor {_text(bioc["release"])} ({_text(bioc["packages"])})')
            parts.append(f'<p>R · renv · {_text(counts["public"])} of {_text(counts["packages"])} records '
                         f'attributed to {sources} · {_text(counts["edges"])} required links · '
                         f'{_text(counts["missing_edges"])} missing links · {_text(counts["optional"])} optional</p>')
            if roots:
                parts.append(f'<p>{len(roots)} approved roots. Installed files and runtime use remain unverified.</p>')
                if calls := project.get("r_calls"):
                    parts.append(f'<p>R {_text(calls["r_version"])} · {_tag(calls["status"])} · '
                                 f'{len(calls["units"])} selected files · {_text(calls["visited"])} functions visited</p>')
            else:
                parts.append('<p>Direct dependencies are unknown. Use <code>--renv-build</code> to approve roots.</p>')
        if build := project.get("mix_build"):
            parts.append(f'<p>Mix production · {_text(build["selected"])} of {_text(build["pins"])} pins approved · '
                         f'{_text(build["roots"])} direct · {_text(build["edges"])} required package links</p>')
            if calls := project.get("elixir_calls"):
                parts.append(f'<p>Elixir on OTP 27 · {_tag(calls["status"])} · '
                             f'{len(calls["modules"])} BEAM modules · {_text(calls["visited"])} functions visited</p>')
        elif project.get("provider") == "hex":
            parts.append('<p>Direct dependencies are unknown. Supply <code>--mix-build</code> to approve '
                         'production roots and package links.</p>')
        if counts := project.get("rebar_counts"):
            parts.append(f'<p>Rebar3 · {counts["pins"]} pins · {counts["packages"]} package entries · '
                         f'{counts["other"]} other sources · {counts["direct"]} level-zero pins</p>')
            if build := project.get("rebar_build"):
                scope = "Approved dependency edges" if build["graph"] else "Only level-zero links to the root"
                parts.append(f'<p>{build["selected"]} approved public Hex instances · {scope}</p>')
                if calls := project.get("erlang_calls"):
                    parts.append(f'<p>Erlang/OTP 27 · {_tag(calls["status"])} · '
                                 f'{len(calls["modules"])} BEAM modules · {_text(calls["visited"])} functions visited</p>')
            else:
                parts.append('<p>The lock omits registry identity. Supply an external '
                             '<code>--rebar-build</code> approval to check public Hex packages.</p>')
        if build := project.get("vcpkg_build"):
            parts.append(f'<p>vcpkg · {_text(build["selected"])} of {_text(build["installed"])} installations '
                         f'approved · {_text(build["direct"])} direct · {_text(build["missing_edges"])} missing links</p>'
                         '<p>Only approved Microsoft registry ports are checked. Installed features affect the '
                         'dependency graph. Their runtime use remains unknown.</p>')
        if build := project.get("conan_build"):
            parts.append(f'<p>Conan selection · {build["host"]} host packages · {build["build"]} build packages</p>'
                         '<p>Both contexts count toward policy. The graph identifies selected binaries. '
                         'Their contents and runtime use remain unverified.</p>')
        if build := project.get("gradle_build"):
            changes = Counter(e["selection"] for e in build["edges"])
            parts.append(f'<p>Gradle runtimeClasspath · {_tag(build["status"])} · '
                         f'{len(build["packages"])} modules · {len(build["edges"])} dependency edges</p>'
                         f'<p>{changes["version_changed"]} version changes · '
                         f'{changes["substituted"]} module substitutions · '
                         f'{build["constraints"]} constraints excluded from paths</p>'
                         '<p>Policy covers every locked configuration. A selected JAR alone cannot prove runtime use.</p>')
            if build["reasons"]:
                parts.append(f'<p>Selection gaps · {_text(", ".join(build["reasons"]))}</p>')
        if build := project.get("swift_build"):
            parts.append(f'<p>SwiftPM selection · {len(build["packages"])} pinned revisions · '
                         f'{len(build["edges"])} package edges</p>'
                         '<p>Policy covers the full lock inventory. Package paths cannot identify '
                         'which modules the application imports or calls.</p>')
        if calls := project.get("cpp_calls"):
            parts.append(f'<p>Clang · Linux x86-64 · {_tag(calls["status"])} · '
                         f'{len(calls["objects"])} reviewed objects · {_text(calls["visited"])} functions visited</p>')
        if calls := project.get("swift_calls"):
            parts.append(f'<p>Swift static calls · {_tag(calls["status"])} · '
                         f'{_text(calls["modules"])} SIL modules · {_text(calls["visited"])} of '
                         f'{_text(calls["functions"])} functions visited</p>')
        if build := project.get("pub_build"):
            sources = Counter(p["source"] for p in build["packages"])
            labels = " · ".join(f"{n} {name}" for name, n in sorted(sources.items()))
            sdks = " · ".join(f'{sdk["name"]} {sdk["version"]}' for sdk in build["sdks"])
            parts.append(f'<p>Dart pub selection · {_text(sdks)} · {len(build["edges"])} dependency edges</p>'
                         f'<p>{_text(labels)}</p>'
                         '<p>Policy covers the full lock inventory. SDK, local and Git packages can connect '
                         'paths but receive no public package identity.</p>')
        if calls := project.get("dart_calls"):
            parts.append(f'<p>Dart static calls · {_tag(calls["status"])} · '
                         f'Analyzer {_text(calls["analyzer"])} · {_text(calls["visited"])} functions visited</p>')
        if build := project.get("cargo_build"):
            root = build["root"]
            parts.append(f'<p>Cargo selection · <code>{_text(build["target"])}</code> · '
                         f'{len(build["packages"])} packages · {len(build["edges"])} dependency edges</p>'
                         f'<p>Root · {_text(root["name"])} {_text(root["version"])} · '
                         f'Metadata features · {_text(", ".join(root["features"]) or "none")}</p>'
                         '<p>Policy covers the entire lockfile. Cargo may combine features across targets '
                         'and dependency kinds. Selection alone cannot establish execution.</p>')
            parts.append(_cargo_edges(build))
        for field, title, owners in (("php_calls", "PHP static calls", "classes"),
                                     ("ruby_calls", "Ruby singleton calls", "classes or modules")):
            if calls := project.get(field):
                parts.append(f'<p>{title} · {_tag(calls["status"])} · '
                             f'Entry <code>{_text(calls["entry"]["symbol"])}</code> · '
                             f'{_text(calls["classes"])} reviewed {owners} · {_text(calls["visited"])} of '
                             f'{_text(calls["methods"])} methods visited</p>')
        if calls := project.get("rust_calls"):
            parts.append(f'<p>Rust static calls · {_tag(calls["status"])} · {_text(calls["target"])} · '
                         f'{len(calls["sources"])} crates · {_text(calls["visited"])} of '
                         f'{_text(calls["functions"])} functions visited</p>')
            parts.append('<details><summary>Reviewed compiler features by crate</summary><ul>')
            for crate, source in calls["sources"].items():
                parts.append(f'<li><code>{_text(crate)}</code> · '
                             f'{_text(", ".join(source["features"]) or "none")}</li>')
            parts.append('</ul></details>')
        if calls := project.get("dotnet_calls"):
            parts.append(f'<p>.NET static calls · {_tag(calls["status"])} · {_text(calls["target"])} · '
                         f'{_text(calls["assemblies"])} assemblies · {_text(calls["visited"])} of '
                         f'{_text(calls["methods"])} methods visited</p>')
            if entry := calls.get("entry"):
                parts.append(f'<p>Managed entry · <code>{_text(entry["owner"])}.{_text(entry["name"])} '
                             f'{_text(entry["signature"], 2048)}</code> · Token 0x{entry["token"]:08x}</p>')
        if calls := project.get("jvm_calls"):
            parts.append(f'<p>JVM static calls · {_tag(calls["status"])} · Java {_text(calls["java"])} · '
                         f'{_text(calls["dependencies"])} dependency JARs · {_text(calls["classes"])} classes · '
                         f'{_text(calls["visited"])} methods visited</p>')
            if flags := jvm_method_summary(calls):
                parts.append(f'<p>Visited JVM methods · {_text(flags)}</p>')
                if "default_argument_helper" in calls["method_flag_counts"]:
                    parts.append('<p>Default argument helpers can contain conditional calls. '
                                 'The scanner does not evaluate argument masks.</p>')
            for note in jvm_review_notes(calls):
                parts.append(f'<p>{_text(note)}</p>')
        if calls := project.get("go_calls"):
            build = calls["build"]
            parts.append(f'<p>Go static calls · {_tag(calls["status"])} · {_text(build["go_version"])} · '
                         f'{_text(build["goos"])}/{_text(build["goarch"])} · CGO off · '
                         f'Tags {_text(", ".join(build["tags"]) or "none")} · '
                         f'{_text(calls["visited"])} of {_text(calls["functions"])} functions visited</p>')
        if evidence := project.get("test_evidence"):
            counts = evidence["counts"]
            node = evidence["scope"] == "node_v8_function_ranges"
            label = "Node V8 function counts" if node else "Python body lines"
            observed = counts.get("function_count_reported" if node else "body_line_reported", 0)
            parts.append(f'<p>{label} · Findings with test evidence · {_text(observed)} reported · '
                         f'{_text(counts.get("not_observed", 0))} not observed · '
                         f'{_text(counts.get("unknown", 0))} unknown · '
                         f'{_text(counts.get("unsupported", 0))} unsupported</p>')
            if node and not evidence["installation_matches_inputs"]:
                parts.append('<p>Could not match the test installation to the manifest and lock.</p>')
        graph = project.get("pin_graph")
        if graph:
            parts.append(f'<p>Python dependency graph {_tag(graph["status"])} · '
                         f'{_text(graph["roots"])} direct · {_text(graph["reachable"])} of {_text(graph["pins"])} '
                         f'pins linked · {_text(graph["edges"])} edges</p>')
        directory = project["artifacts"]

        def artifact(filename):
            if assets is not None:
                return assets.get((directory, filename))
            return _artifact(output, directory, filename)

        if project.get("findings"):
            items = artifact("open-risks.json")
            if items is None:
                parts.append('<p>Risk details unavailable. See open-risks.json.</p>')
            _link_risks(name, items or [], risks)
        if not recheck and update not in ("not_requested", "incomplete_inputs"):
            evidence = artifact("proposal.json")
            if evidence is None:
                parts.append('<p>Update details unavailable. See proposal.json.</p>')
            else:
                eligible = update == "proposed" and evidence.get("apply_eligible") is True
                parts.append(_proposal(evidence, eligible))
                for action in evidence.get("actions", []):
                    key = name, action.get("purl")
                    if key in proposals:
                        proposals[key] = action, eligible
    return "".join(parts) + '</article>'


def _decision(row, risk, proposal, applied):
    action, eligible = proposal or ({}, False)
    hint = risk.get("candidate_version") if risk else None
    if not hint:
        for floor in action.get("advisory_floors", []):
            if floor["id"] == row.get("cve"):
                hint = floor["fixed_version"]
                break
    selected = _proposed(action, eligible)
    target = action.get("candidate_version") if selected else None
    written = "written" if selected and row["manifest"] in applied else "not_written"
    if proposal is None and row["manifest"] in applied:
        # A file-level write alone cannot identify which package changed.
        written, target = "unknown", "Unavailable"
    return ('<div class="decision">'
            f'<div><small>Advisory hint</small><code>{_text(hint or "Unavailable")}</code></div>'
            f'<div><small>Proposed version</small><code>{_text(target or "None")}</code></div>'
            f'<div><small>Checkout</small>{_tag(written)}</div></div>')


def _percentage(value):
    if type(value) in (float, int) and 0 <= value <= 1:
        return f"{value * 100:.6g}%" if value else "0%"
    return None


def _risk_display(signals):
    """Keep CVE-level evidence distinct from the update decision and static paths."""
    if not signals:
        return "", "", ""
    kev, epss = signals["kev"], signals["epss"]
    badges, detail = [], []
    cves = signals["cves"]
    if cves:
        mapped = ", ".join(_text(cve, 80) for cve in cves[:5])
        detail.append(f'<p>Mapped CVEs · {mapped}{"…" if len(cves) > 5 else ""}</p>')
    else:
        detail.append("<p>No mapped CVE</p>")
    status = kev.get("status")
    if status not in ("listed", "not_listed", "unknown", "not_checked"):
        status = "unknown"
    if status != "not_checked":
        badges.append(f'<span class="tag kev">KEV {_words(status)}</span>')
    if status == "listed":
        for match in kev["matches"][:5]:
            detail.append(f'<p>KEV · {_text(match.get("cve"), 80)} · Added {_text(match.get("date_added"), 32)}</p>')
        if len(kev["matches"]) > 5:
            detail.append("<p>Showing 5 KEV matches. See findings.json for the full list.</p>")
    if epss.get("status") != "not_checked":
        score = _percentage(epss.get("max_probability")) if epss.get("status") == "scored" else None
        if score and epss.get("cve"):
            percentile = _percentage(epss.get("percentile")) or "unknown"
            detail.append(f'<p>Highest EPSS · {_text(epss["cve"], 80)} · {score} probability'
                          f' · Percentile · {percentile} · CVEs scored · {_text(epss.get("scored"))}</p>')
        else:
            score = "unknown"
        badges.append(f'<span class="tag epss">EPSS {score}</span>')
    return f' data-kev="{status}"', " ".join(badges), '<div class="risk-detail">' + "".join(detail) + '</div>'


def _v8_evidence(data):
    parts = ['<div class="label">Test evidence</div>', _tag(data["status"])]
    for row in data["instances"][:10]:
        name = f' · {_text(row["qualified_name"])}' if row["qualified_name"] else ""
        if row["count"] is None:
            detail = _words(row["reason"])
        elif row["count"]:
            detail = f'V8 reported a function count of {_text(row["count"])}.'
        else:
            detail = "V8 recorded zero calls in this process. Other runs may call the function."
        parts.append(f'<p><code>{_text(row["component_ref"])}{name}</code> · {detail}</p>')
    if not data["instances"]:
        parts.append(f'<p>{_words(data["reason"])}</p>')
    elif len(data["instances"]) > 10:
        parts.append('<p>Showing 10 targets. See findings.json for the full list.</p>')
    parts.append('<p>Counts refer to one Node coverage file. Check that it came from this build. '
                 'They cannot identify the caller or establish production use or the advisory conditions.</p>')
    return "".join(parts)


def _test_evidence(data):
    if not data:
        return ""
    if data.get("scope") == "node_v8_function_ranges":
        return _v8_evidence(data)
    state = data["status"]
    if state in {"body_line_reported", "not_observed"}:
        symbol = f'<code>{_text(data["qualified_name"])}</code>'
        if state == "body_line_reported":
            message = (f'Coverage recorded a body line in {symbol} at line {_text(data["first_line"])}. '
                       f'Total body lines reported: {_text(data["lines_reported"])}.')
        else:
            message = f'No body line was recorded for {symbol}. Other runs may reach it.'
        message += ' The installed source matches the reviewed wheel. Verify that the report came from this build.'
    else:
        message = f'Cannot attribute test lines. Reason: {_words(data["reason"])}.'
    return ('<div class="label">Test evidence</div>' + _tag(state) + '<p>' + message +
            ' This does not establish a production call path or the advisory conditions.</p>')


def _go_scope(data, matches, *, reviewed=False):
    status = data["status"]
    message = {
        "imported": "A root import chain includes a package listed by OSV.",
        "not_in_export": "No OSV-listed package appears in this export. Other builds may differ.",
        "unknown": "The available evidence cannot establish a package match.",
    }[status]
    parts = [f'<strong>OSV package scope</strong> {_tag(status)}']
    if not data["complete"]:
        parts.append(_tag("partial"))
    if data["platform_restricted"]:
        parts.append(_tag("platform restrictions"))
    if data["symbols_declared"]:
        parts.append(_tag("symbols listed"))
    parts.append(f'<p>{message}</p>')
    packages = sorted(data["affected_packages"], key=lambda name: "go-import:" + name not in matches)
    if packages:
        names = ", ".join(f'<code>{_text(name, 1024)}</code>' for name in packages[:10])
        more = " … See findings.json for the full list." if len(packages) > 10 else ""
        parts.append(f'<p>OSV packages for this version · {names}{more}</p>')
    if data["reasons"]:
        parts.append(f'<p>Limits · {_reasons(data["reasons"])}</p>')
    if reviewed:
        parts.append('<p class="sub">This comparison covers package imports. '
                     'The separate call review uses the approved build and target catalog.</p>')
    else:
        parts.append('<p class="sub">Calls and platform conditions were not assessed. '
                     'Runtime reachability remains unknown. The finding stays open.</p>')
    return " ".join(parts)


def _source_calls(data, language):
    start = "main" if language in {"Go", "Rust", "Dart"} else "the reviewed entry"
    message = {
        "reachable": f"A static path connects {start} to a reviewed function in this build.",
        "no_path_found": f"No path from {start} to a reviewed target was found within the selected call model.",
        "unknown": "The selected call model could not resolve every relevant call.",
        "unsupported": "No reviewed target matches this package version and advisory.",
    }[data["status"]]
    title = "Ruby singleton call review" if language == "Ruby" else language + " static call review"
    parts = [f'<div class="label">{title}</div>', _tag(data["status"]), f'<p>{message}</p>']
    for witness in data["witnesses"]:
        parts.append(f'<details class="reviewed-static"><summary>{_text(witness["advisory"])} · '
                     f'{_text(witness["component_ref"])}</summary>')
        if revision := witness.get("reference") or witness.get("revision"):
            parts.append(f'<p>Reviewed revision · <code>{_text(revision)}</code></p>')
        parts.append('<ol>')
        for node in witness["steps"]:
            if language in ("Deno", "Lua"):
                site = f' · Call at line {_text(node["call_line"])}' if node["call_line"] else ""
                owner = "Application entry"
                if language == "Deno" and node["deno_id"]:
                    owner = f'Lock ID SHA-256 <code>{_text(node["deno_id"])}</code>'
                if language == "Lua" and node["component_ref"]:
                    owner = f'Module <code>{_text(node["module"])}</code> · {_text(node["component_ref"])}'
                parts.append(f'<li><code>{_text(node["file"])} · {_text(node["name"])}</code> · '
                             f'Line {_text(node["line"])}{site}<br><span class="sub">{owner}<br>'
                             f'Source SHA-256 <code>{_text(node["source_sha256"])}</code></span></li>')
                continue
            if language == "OCaml":
                symbol = f'{_text(node["module"])}.{_text(node["name"])}/{_text(node["arity"])}'
                owner = _text(node["component_ref"] or "Application")
                site = f' · Call at line {_text(node["call_line"])}' if node["call_line"] else ""
                parts.append(f'<li><code>{symbol}</code> · Defined at line {_text(node["line"])}{site}'
                             f'<br><span class="sub">{owner} · Interface digest '
                             f'<code>{_text(node["interface_digest"])}</code></span></li>')
                continue
            if language == "Haskell":
                symbol = f'{_text(node["module"])}.{_text(node["name"])}/{_text(node["arity"])}'
                parts.append(f'<li><code>{symbol}</code> · {_text(node["unit_id"])} · {_text(node["component"])}'
                             f'<br><span class="sub">GHC source fingerprint '
                             f'<code>{_text(node["source_fingerprint"])}</code></span></li>')
                continue
            if language == "C and C++":
                owner = _text(node["component_ref"] or "Application")
                site = f' · Call at IR line {_text(node["call_line"])}' if node["call_line"] else ""
                parts.append(f'<li><code>{_text(node["symbol"])}</code> · '
                             f'{_text(node["object"])}.ll line {_text(node["line"])}{site}'
                             f'<br><span class="sub">{owner} · Object offset {_text(node["offset"])} · SHA-256 '
                             f'<code>{_text(node["object_sha256"])}</code></span></li>')
                continue
            if language == "Julia":
                symbol = f'{_text(node["module"])}.{_text(node["symbol"])}/{_text(node["arity"])}'
                owner = _text(node["component_ref"] or "Application")
                site = f' · Call at line {_text(node["call_line"])}' if node["call_line"] else ""
                parts.append(f'<li><code>{symbol}</code> · Defined at line {_text(node["line"])}{site}'
                             f'<br><span class="sub">{owner} · Source SHA-256 '
                             f'<code>{_text(node["sha256"])}</code></span></li>')
                continue
            if language == "R":
                symbol = _text(node["symbol"])
                owner = _text(node["component_ref"] or "Application")
                label = (" · Calls " + _text(node["namespace"]) + "::" if node["namespace"] else " · Local call")
                site = f'{label} at line {_text(node["call_line"])}' if node["call_line"] else ""
                parts.append(f'<li><code>{symbol}</code> · Defined at line {_text(node["line"])}{site}'
                             f'<br><span class="sub">{owner} · Source SHA-256 '
                             f'<code>{_text(node["sha256"])}</code></span></li>')
                continue
            if language in ("Erlang", "Elixir", "Gleam"):
                separator = ":" if language == "Erlang" else "."
                symbol = f'{_text(node["module"])}{separator}{_text(node["function"])}/{_text(node["arity"])}'
                site = (f' · {_text(node["opcode"])} at byte {_text(node["offset"])}'
                        if node["offset"] is not None else "")
                owner = _text(node["component_ref"] or "Application")
                parts.append(f'<li><code>{symbol}</code>{site}<br><span class="sub">{owner} · BEAM SHA-256 '
                             f'<code>{_text(node["beam_sha256"])}</code></span></li>')
                continue
            unit = "SIL line" if language == "Swift" else "line"
            site = f' · Call at {unit} {_text(node["call_line"])}' if node["call_line"] else ""
            if language == "Rust":
                symbol = f'{_text(node["crate"])}::{_text(node["function"])}'
            elif language in {"PHP", "Ruby"}:
                symbol = f'{_text(node["purl"])} · {_text(node["symbol"])}'
            elif language == "Swift":
                symbol = f'{_text(node["module"])} · {_text(node["symbol"], 1024)}'
            else:
                symbol = f'{_text(node["package"])}.{_text(node["symbol"])}'
            source = ""
            if language in {"Dart", "Swift"}:
                package = _text(node["purl"] or "Application")
                artifact = "SIL" if language == "Swift" else "Source"
                source = (f'<br><span class="sub">{package} · {artifact} SHA-256 '
                          f'<code>{_text(node["sha256"])}</code></span>')
            parts.append(f'<li><code>{symbol}</code> · '
                         f'Defined at {unit} {_text(node["line"])}{site}{source}</li>')
        parts.append('</ol></details>')
    if data["reasons"]:
        parts.append(f'<p>Limits · {_reasons(data["reasons"])}</p>')
    parts.append(f'<p class="sub">This review starts at {start} and excludes initialization. '
                 'Runtime conditions remain unverified. The finding stays open.</p>')
    return "".join(parts)


_JVM_FLAGS = {"bridge": "bridge", "synthetic": "synthetic", "default_argument_helper": "default argument helper",
              "static_invoke_helper": "static invoke helper", "groovy_generated": "Groovy generated marker"}


def jvm_review_notes(calls):
    if jars := calls.get("clojure_source_jars"):
        yield f"Clojure source-only JARs · {len(jars)}. No bytecode was available for these dependencies."
    if "clojure_var_dispatch" in calls["reasons"]:
        yield "Clojure dynamic calls · The function selected by a Var or IFn remains unresolved."
    if "clojure_namespace_loading" in calls["reasons"]:
        yield "Clojure loading · Namespace initialization and loaded source remain unverified."
    if "groovy_generated" in calls.get("method_flag_counts", {}):
        yield "Groovy · Marked methods carry @groovy.transform.Generated. Check their bytecode for delegation."
    if "groovy_dynamic_dispatch" in calls["reasons"]:
        yield "Groovy dynamic calls · The runtime selects the destination. The scanner leaves it unresolved."


def jvm_method_summary(calls):
    counts = calls.get("method_flag_counts", {})
    return " · ".join(f"{label} {counts[key]}" for key, label in _JVM_FLAGS.items()
                      if type(counts.get(key)) is int and counts[key] > 0)


def _jvm_calls(data):
    message = {
        "reachable": "A static bytecode path connects main to the reviewed method descriptor.",
        "no_path_found": "No path to a reviewed descriptor was found on the selected classpath.",
        "unknown": "Dispatch or missing bytecode left the call path unresolved.",
        "unsupported": "No reviewed method matches this version and advisory.",
    }[data["status"]]
    parts = ['<div class="label">JVM static call review</div>', _tag(data["status"]), f'<p>{message}</p>']
    for witness in data["witnesses"]:
        parts.append(f'<details class="reviewed-static"><summary>{_text(witness["advisory"])} · '
                     f'{len(witness["steps"])} methods</summary><ol>')
        for node in witness["steps"]:
            site = f' · {_text(node["opcode"])} at byte {_text(node["offset"])}' if node["opcode"] else ""
            labels = "".join(f' <span class="tag">{label}</span>' for key, label in _JVM_FLAGS.items()
                             if key in node.get("method_flags", ()))
            parts.append(f'<li><code>{_text(node["owner"], 1024)}.{_text(node["name"])}'
                         f'{_text(node["descriptor"], MAX_METHOD_DESCRIPTOR)}</code>{labels}{site}</li>')
        parts.append('</ol></details>')
    if data["reasons"]:
        parts.append(f'<p>Limits · {_reasons(data["reasons"])}</p>')
    parts.append('<p class="sub">Static calls only. Runtime conditions remain unverified. '
                 'The finding stays open.</p>')
    return "".join(parts)


def _dotnet_calls(data):
    message = {
        "reachable": "A static IL path connects the application entry to the reviewed method.",
        "no_path_found": "The selected call graph contains no path to a reviewed method from this entry.",
        "unknown": "A gap in the modeled calls prevents a conclusion.",
        "unsupported": "No reviewed method matches this version and advisory on the selected target.",
    }[data["status"]]
    parts = ['<div class="label">.NET static call review</div>', _tag(data["status"]),
             f'<p>NuGet target · <code>{_text(data["target"])}</code></p><p>{message}</p>']
    for witness in data["witnesses"]:
        parts.append(f'<details class="reviewed-static"><summary>{_text(witness["advisory"])} · '
                     f'{len(witness["steps"])} methods</summary><ol>')
        for node in witness["steps"]:
            site = f' · {_text(node["opcode"])} at IL_{node["offset"]:04x}' if node["opcode"] else ""
            parts.append(f'<li><code>{_text(node["owner"])}.{_text(node["name"])} '
                         f'{_text(node["signature"], 2048)}</code>{site}<br>'
                         f'<span class="sub">MVID {_text(node["mvid"])} · Token 0x{node["token"]:08x}</span></li>')
        parts.append('</ol></details>')
    if data["reasons"]:
        parts.append(f'<p>Limits · {_reasons(data["reasons"])}</p>')
    parts.append('<p class="sub">Only the selected runtime assets were reviewed. '
                 'Other targets and runtime conditions remain unverified. The finding stays open.</p>')
    return "".join(parts)


def _cargo_edges(build):
    names = {pkg["ref"]: pkg["purl"] for pkg in build["packages"]}
    names["depreach:root"] = build["root"]["name"]
    edges = build["edges"]
    parts = ['<details><summary>Declared Cargo edges</summary>'
             '<p>Target predicates are shown as supplied. Mixed conditional scopes can remain unknown.</p><ol>']
    for edge in edges[:100]:
        target = f' · <code>{_text(edge["target"])}</code>' if edge["target"] else ""
        parts.append(f'<li>{_text(names[edge["from"]])} → {_text(names[edge["to"]])} '
                     f'as <code>{_text(edge["alias"])}</code> · {_text(edge["kind"])}{target}</li>')
    parts.append('</ol>')
    if len(edges) > 100:
        parts.append('<p>Showing the first 100 edges. See summary.json for the full selection.</p>')
    return "".join(parts) + "</details>"


def _installed_binary(item):
    return _text(f'{item["binary"]}:{item["architecture"]}@{item["version"]}', 460)


_LEVELS = {"CRITICAL": "#ff5477", "HIGH": "#ff946a", "MEDIUM": "#ffd074",
           "LOW": "#66d7fc", "UNKNOWN": "#98a5b7"}


_STYLE += "".join(f".breakdown .{level}{{--dot:{color}}}" for level, color in _LEVELS.items())
_FIX_LABELS = {"fix_available": "Available", "candidate": "Candidate", "conflicting": "Conflicting",
               "no_fix_available": "Unavailable", "unknown": "Unknown"}


def _severity(row):
    level = str(row.get("severity") or "UNKNOWN").upper()
    return level if level in _LEVELS else "UNKNOWN"


def _installations(row):
    """Classify only recorded, resolved paths to an affected component."""
    refs = dict.fromkeys(row.get("component_refs") or ())
    for path in row.get("installation_paths", row.get("dependency_paths", [])):
        ref = path.get("component_ref")
        steps = path.get("steps")
        if ref not in refs or not steps or path.get("status") != "resolved" or path.get("truncated"):
            continue
        refs[ref] = "direct" if len(steps) == 1 else "transitive"
    return refs


def _relations(values):
    counts = Counter(values)
    return (f'{counts["direct"]} direct · {counts["transitive"]} transitive · '
            f'{counts[None]} unknown')


def _overview(summary, rows):
    counts = Counter()
    copies = {}
    missing = False
    for row in rows:
        counts[_severity(row)] += 1
        refs = _installations(row)
        missing |= not refs
        for ref, relation in refs.items():
            key = row["manifest"], ref
            if copies.setdefault(key, relation) != relation:
                copies[key] = None
    total = sum(counts.values())
    incomplete = summary["errors"] or summary["skipped"] or summary["coverage"] != "complete_for_inputs"
    number = str(len(copies))
    if missing or (not total and not summary["versions_checked"]):
        number = f"≥ {number}" if copies else "Unknown"
    bars, labels = [], []
    offset = 0
    for level, color in _LEVELS.items():
        count = counts[level]
        labels.append(f'<span class="{level}">{level.title()} <b>{count}</b></span>')
        if count:
            bars.append(f'<rect x="{offset}" width="{count}" height="1" fill="{color}"/>')
            offset += count
    if not total:
        action = ("Check skipped inputs and restore missing scan data before relying on this result."
                  if incomplete or not summary["versions_checked"] else "Repeat the scan when dependencies change.")
    elif "transitive" in copies.values():
        action = "Check parent updates for transitive dependencies. Test changes and rescan."
    else:
        action = "Review the highest severity first. Test updates and rescan."
    return (f'<section class="overview panel"><div><h2>Affected installations</h2>'
            f'<strong>{number}</strong><div class="sub">{_relations(copies.values())}</div></div>'
            f'<div><h2>Findings by severity · {total}</h2><svg aria-hidden="true" viewBox="0 0 {total or 1} 1" '
            f'preserveAspectRatio="none">{"".join(bars)}</svg><div class="breakdown">{"".join(labels)}</div></div>'
            f'</section><p class="next"><b>Next step</b> · {action}</p>')


def _usage(row, selected):
    if (row.get("reviewed_static_evidence") or {}).get("witnesses"):
        return "reviewed"
    if selected and selected[0] == row["manifest"] and selected[1] in row.get("component_refs", []):
        return "package"
    return "missing"


def _selected_path(row, npm):
    if not npm or not npm["installation_id"] or row["manifest"] != npm["manifest"]:
        return ""
    ref = npm["component_ref"]
    if ref not in row["component_refs"]:
        return ""
    paths = [p for p in row.get("installation_paths", []) if p["component_ref"] == ref]
    route = "Dependency path incomplete. Verify the lockfile and parent links."
    if len(paths) == 1 and paths[0]["status"] == "resolved" and not paths[0].get("truncated"):
        steps = paths[0]["steps"]
        if steps and len(steps) <= 24:
            route = " → ".join(_text(s["to"].removeprefix("npm-instance:"), 180) for s in steps)
    parent = ""
    valid_path = len(paths) == 1 and paths[0]["status"] == "resolved" and not paths[0].get("truncated")
    if valid_path and len(paths[0]["steps"]) > 1 and npm["counts"]["parent_only"]:
        observation = next((f for f in npm["files"] if npm["installation_id"] in f["downstream_refs"]), None)
        if observation:
            name = _text(paths[0]["steps"][0]["to"], 180)
            role = "parent" if len(paths[0]["steps"]) == 2 else "top-level dependency"
            target = _text(paths[0]["steps"][1]["to"], 180)
            parent = (f'<p>Observed a call to the {role} <code>{name}</code>. '
                      f'First unverified call · <code>{name} → {target}</code></p>'
                      '<details><summary>Parent call source</summary>'
                      f'<code>{_text(observation["file_id"])}</code> · '
                      f'<code>{_text(observation["source_sha256"])}</code></details>')
    witnesses = (row.get("reviewed_static_evidence") or {}).get("witnesses", [])
    reviewed = any(w["component_ref"] == ref for w in witnesses)
    if not npm["counts"]["direct"] and parent:
        action = ("Trace the missing call across the first unverified edge. A parent call alone cannot "
                  "identify the affected target in this copy.")
        if reviewed:
            action += " A separate reviewed path exists. Check its runtime conditions independently."
    elif not npm["counts"]["direct"]:
        action = "Trace the missing call into this installed copy."
    elif "wrapper_unresolved" in npm["gaps"]:
        action = "Check the unresolved local wrapper before following the package call."
    elif not reviewed:
        action = "Map the package call to the advisory target."
    else:
        action = "Check runtime conditions for the recorded static path."
    if npm.get("status") == "partial" or npm.get("gaps"):
        action += " Coverage is limited. Resolve the recorded gaps before drawing conclusions."
    copy = _text(ref.removeprefix("npm-instance:"), 512)
    return (f'<div class="selected-path"><b>Selected dependency path</b><p>Selected copy <code>{copy}</code></p>'
            f'<p>{route}</p>{parent}<p>{action}</p></div>')


def _review_matches(row, risk):
    from scripts.mitigations import _identifier

    if not risk or not row.get("purl") or row["purl"] != risk.get("purl"):
        return False
    detail = risk.get("mitigation")
    if not isinstance(detail, dict) or risk.get("status") != "open":
        return False
    ids = {_identifier(value) for value in (risk.get("advisory"), *risk.get("aliases", []))} - {None}
    if _identifier(row.get("cve")) not in ids or _identifier(detail.get("advisory")) not in ids:
        return False
    refs, recorded = row.get("component_refs"), risk.get("component_refs")
    return (all(isinstance(values, list) and values and all(isinstance(v, str) and v for v in values)
                for values in (refs, recorded)) and set(refs) == set(recorded))


def _review_queue(rows, risks, today):
    entries = {}
    order = ("expired", "due today", "upcoming", "missing", "superseded")
    for row in islice(rows, _LIMIT):
        risk = risks.get(_risk_key(row["manifest"], row["purl"], row["cve"]))
        if not _review_matches(row, risk):
            continue
        detail = risk["mitigation"]
        value = detail.get("review_by")
        label = _review_deadline(value, today)
        if risk.get("mitigation_status") == "superseded":
            label = "superseded"
        if label == "invalid":
            label = "missing"
        for ref in risk["component_refs"]:
            key = (row["manifest"], row["purl"], risk["advisory"], ref)
            entries[key] = (order.index(label), value if label not in ("missing", "superseded") else "")
    if not entries:
        return ""
    counts = Counter(rank for rank, _ in entries.values())
    totals = ", ".join(f"{label} {counts[i]}" for i, label in enumerate(order))
    items = []
    for key, (rank, deadline) in sorted(entries.items(), key=lambda pair: (pair[1], pair[0]))[:20]:
        identity = " / ".join(_text(value, 180) for value in key)
        items.append(f"<li>{order[rank]} {_text(deadline)} <code>{identity}</code></li>")
    return (f'<details class="panel"><summary>Recorded mitigation reviews as of {today.isoformat()} UTC '
            f'({len(entries)} installation and advisory pairs)</summary><p>{totals}</p>'
            f'<p>First {len(items)} reviews in the displayed inventory. Risks remain open.</p>'
            f'<ol>{"".join(items)}</ol></details>')


def _finding_note(row, refs, selected):
    def clean(value):
        text = " ".join(str(value or "unknown").split())
        if "://" in text:
            return "unavailable"
        if len(text) > 240:
            return text[:100] + " ... " + text[-100:] + " (shortened, see findings.json)"
        return text

    lines = [f"Advisory: {clean(row.get('cve'))}", f"Package: {clean(row.get('purl'))}",
             f"Input: {clean(row.get('manifest'))}"]
    paths = {}
    for path in row.get("installation_paths", row.get("dependency_paths", [])):
        ref = path.get("component_ref")
        paths[ref] = None if ref in paths else path
    preferred = selected[1] if selected and selected[0] == row["manifest"] and selected[1] in refs else None
    ordered = chain([preferred], (ref for ref in refs if ref != preferred)) if preferred else refs
    for ref in islice(ordered, 4):
        path = paths.get(ref)
        route = "unknown"
        if path and path.get("status") == "resolved" and not path.get("truncated"):
            steps = path.get("steps", [])
            if steps and len(steps) <= 8 and all(step.get("to") for step in steps):
                route = " -> ".join(clean(step["to"]) for step in steps)
        lines.append(f"Installation: {clean(ref)} | Path: {route}")
        if selected == (row["manifest"], ref):
            lines.append("Package call hint for this copy only. Advisory target unconfirmed by this hint.")
    if len(refs) > 4:
        lines.append(f"{len(refs) - 4} additional installations in findings.json.")
    if not refs:
        lines.append("Installation and path unavailable.")
    lines.append("Limit: static evidence cannot establish runtime exposure.")
    lines.append("Next: verify each installed path and check the affected target before remediation.")
    body = html.escape("\n".join(lines), quote=False)
    return ('<details class="note"><summary>Copy finding summary</summary>'
            f'<label>Select text<textarea readonly rows="8" spellcheck="false">{body}</textarea></label></details>')


def _finding(row, risk, proposal, applied, *, recheck=False, selected=None, npm=None, blocker=False):
    level = _severity(row)
    refs = _installations(row)
    relations = set(refs.values())
    relation = "mixed" if len(relations) > 1 else next(iter(relations), None) or "unknown"
    counts = _relations(refs.values()) if refs else "Installation identity unavailable"
    scope = "" if recheck else f'<span class="scope">{counts}</span>'
    fix = (risk or {}).get("fix_status")
    if fix not in _FIX_LABELS:
        fix = "unknown"
    style = "fix available" if fix == "fix_available" else "fix"
    attrs, badges, evidence = _risk_display(None if recheck else row.get("risk"))
    anchor = ' id="first-blocker" open' if blocker else ''
    back = '<a href="#scan-decision">Back to decision</a>' if blocker else ''
    body = [f'<details{anchor} class="finding" data-level="{level}"{attrs} data-relation="{relation}" data-fix="{fix}" data-usage="{_usage(row, selected)}">'
            f'<summary><strong>{_text(row.get("package"))}</strong> '
            f'<code><span class="sr">Installed </span>{_text(row.get("installed_version"))}</code> '
            f'<span class="advisory">{_text(row.get("cve"))} {badges}</span> '
            f'<span class="relation"><span class="sr">Dependency </span>{relation.title()}</span> {_tag(level)} '
            f'<span class="{style}"><span class="sr">Fix </span>{_FIX_LABELS[fix]}</span></summary>'
            f'{back}<div class="body"><code>{_text(row["manifest"])}</code>{scope}'
            f'<p>{_text(row.get("description", ""), 4096)}</p>', evidence, _selected_path(row, npm)]
    if recheck:
        body.append('<div class="label">Saved package identity</div>' + f'<code>{_text(row["purl"])}</code>')
        if risk and risk.get("candidate_version"):
            body.append(f'<p>Advisory hint · <code>{_text(risk["candidate_version"])}</code></p>')
    else:
        body.extend(['<div class="label">Open risk in original input</div>', _decision(row, risk, proposal, applied)])
    if source := row.get("purl_evidence"):
        body.append('<div class="label">Local PURL catalog · exact release</div>'
                    f'<p>Registry <code>{_text(source["registry"])}</code><br>'
                    f'Record SHA-256 <code>{_text(source["record_sha256"])}</code></p>')
    if build := row.get("gradle_build_evidence"):
        body.append('<div class="label">Gradle runtimeClasspath</div>')
        for item in build["instances"]:
            if item["status"] == "other_configuration":
                body.append('<p>Locked for other configurations only. Still included in policy.</p>')
            elif item["status"] == "unknown":
                body.append('<p>Locked for runtimeClasspath. The approved export could not confirm a path.</p>')
            else:
                body.append('<ol>')
                for step in item["steps"]:
                    labels = ", ".join(label.replace("_", " ") for label in step["selection"])
                    body.append(f'<li><code>{_text(step["purl"], 768)}</code> · {_text(labels)}</li>')
                body.append('</ol>')
                if item["jar_sha256"]:
                    body.append(f'<p>Selected JAR SHA-256 · <code>{_text(item["jar_sha256"])}</code></p>')
                else:
                    body.append('<p>JAR identity unavailable.</p>')
    if build := row.get("swift_build_evidence"):
        body.append('<div class="label">SwiftPM selection</div><ol>')
        for step in build["steps"]:
            body.append(f'<li><code>{_text(step["purl"], 768)}</code> · '
                        f'<code>{_text(step["revision"])}</code></li>')
        body.append('</ol><p>Package path from the root with approved checkout revisions.</p>')
        if calls := row.get("swift_call_evidence"):
            body.append(_source_calls(calls, "Swift"))
    if build := row.get("pub_build_evidence"):
        body.append('<div class="label">Dart pub selection</div>')
        for path in build["paths"]:
            label = "Application" if path["scope"] == "main" else "Development"
            chain = " → ".join(_text(step.get("purl", step["ref"]), 768) for step in path["steps"])
            body.append(f'<p class="path">{label} · <code>root → {chain}</code></p>')
        if calls := row.get("dart_call_evidence"):
            body.append(_source_calls(calls, "Dart"))
        else:
            body.append('<p>These are package paths from the approved dependency export. '
                        'Function calls were not evaluated.</p>')
    if build := row.get("cargo_build_evidence"):
        body.append(f'<div class="label">Cargo selection</div><p>{_tag(build["status"])} · '
                    f'<code>{_text(build["target"])}</code></p>')
        for pkg in build["packages"]:
            body.append(f'<p>Scopes · {_text(", ".join(pkg["scopes"]))} · '
                        f'Metadata features · {_text(", ".join(pkg["features"]) or "none")}</p>')
        if not build["packages"]:
            body.append('<p>Only absent from this export. The locked version remains in scope for policy.</p>')
    if ruby := row.get("ruby_call_evidence"):
        body.append(_source_calls(ruby, "Ruby"))
    if php := row.get("php_call_evidence"):
        body.append(_source_calls(php, "PHP"))
    if rust := row.get("rust_call_evidence"):
        body.append(_source_calls(rust, "Rust"))
    if dotnet := row.get("dotnet_call_evidence"):
        body.append(_dotnet_calls(dotnet))
    if jvm := row.get("jvm_call_evidence"):
        body.append(_jvm_calls(jvm))
    if erlang := row.get("erlang_call_evidence"):
        body.append(_source_calls(erlang, "Erlang"))
    if elixir := row.get("elixir_call_evidence"):
        body.append(_source_calls(elixir, "Elixir"))
    if deno := row.get("deno_call_evidence"):
        body.append(_source_calls(deno, "Deno"))
    if lua := row.get("lua_call_evidence"):
        body.append(_source_calls(lua, "Lua"))
    if gleam := row.get("gleam_call_evidence"):
        body.append(_source_calls(gleam, "Gleam"))
    if julia := row.get("julia_call_evidence"):
        body.append(_source_calls(julia, "Julia"))
    if haskell := row.get("haskell_call_evidence"):
        body.append(_source_calls(haskell, "Haskell"))
    if ocaml := row.get("ocaml_call_evidence"):
        body.append(_source_calls(ocaml, "OCaml"))
    if cpp := row.get("cpp_call_evidence"):
        body.append(_source_calls(cpp, "C and C++"))
    if r_calls := row.get("r_call_evidence"):
        body.append(_source_calls(r_calls, "R"))
    is_go_list = row["manifest"].split("/")[-1] == "go-deps.json" and row["purl"].startswith("pkg:golang/")
    paths = row.get("installation_paths", row.get("dependency_paths", []))
    matches = set()
    if is_go_list:
        if calls := row.get("go_call_evidence"):
            body.append(_source_calls(calls, "Go"))
        body.append('<div class="label">Go package imports</div>')
        if imports := row.get("go_package_evidence"):
            matches = set(imports["imported_refs"])
            body.append(_go_scope(imports, matches, reviewed=bool(calls)))
            if matches:
                paths = sorted(paths, key=lambda path: path["component_ref"] not in matches)
        elif not calls:
            body.append('<p>These imports lead to a module version listed in an advisory. '
                        'Calls to affected functions were not assessed.</p>')
    else:
        body.append('<div class="label">Dependency evidence</div>')
    for path in paths[:10]:
        steps = path.get("steps", [])
        matched = path.get("component_ref") in matches
        adapter = next((name for name in OS_EXPORTS if name in path), None)
        if is_go_list and steps:
            explanation = " → ".join(_text(step["to"].removeprefix("go-import:"), 180) for step in steps[:24])
        elif adapter and steps:
            explanation = " → ".join(_installed_binary(step[adapter]) for step in steps[:24])
        elif "wordpress" in path and steps:
            explanation = " → ".join(
                f'{_text(step["purl"].removeprefix("pkg:generic/wordpress/").partition("?")[0])} '
                f'({_text(step["wordpress"]["status"])})' for step in steps[:24])
        else:
            explanation = " → ".join(_text(step["purl"], 180) for step in steps[:24]) if steps else _reasons(path["reasons"])
        if len(steps) > 24 or path.get("truncated"):
            explanation += " → …"
            if matched:
                explanation += " → " + _text(path["component_ref"].removeprefix("go-import:"), 1024)
        identity = row["purl"] if is_go_list and steps else path["component_ref"]
        context = ""
        if adapter:
            binary = path[adapter]
            role = "Approved root" if binary["root"] else "Installed binary"
            context = (f'<strong>{OS_EXPORTS[adapter]} · {role}</strong> · <code>{_installed_binary(binary)}</code><br>'
                       f'Source candidate · <code>{_text(row["purl"], 1024)}</code><br>')
        if selection := path.get("purl_selection"):
            scope = "Approved root" if selection["root"] else "Selected instance"
            context = (f'<strong>{scope}</strong><br>'
                       f'Component reference SHA-256 <code>{_text(selection["ref_sha256"])}</code><br>')
        if extension := path.get("wordpress"):
            scope = "Approved root" if extension["root"] else "Installed extension"
            context = (f'<strong>WordPress · {_text(extension["kind"])} · {_text(extension["status"])}</strong><br>'
                       f'{scope}<br>')
        if shard := path.get("shards"):
            scope = "Production root" if shard["root"] else "Transitive package"
            context = (f'<strong>Crystal · {scope}</strong> · {_text(shard["name"])} {_text(shard["version"])}<br>'
                       f'Approved {_text(shard["selector"])} · selector SHA-256 <code>{_text(shard["selector_sha256"])}</code><br>'
                       f'Manifest SHA-256 <code>{_text(shard["manifest_sha256"])}</code><br>')
        if zig := path.get("zig"):
            scope = "Approved root" if zig["root"] else "Transitive package"
            context = (f'<strong>Zig · {scope}</strong> · {_text(zig["aliases"])} selected aliases<br>'
                       f'Zig package hash <code>{_text(zig["hash"])}</code><br>'
                       f'Archive SHA-256 <code>{_text(zig["archive_sha256"])}</code><br>')
        if rock := path.get("luarocks"):
            role = {"dependencies": "Runtime", "build_dependencies": "Build", "test_dependencies": "Test"}
            scope = "Approved root" if rock["root"] else "Selected rock"
            links = "Dependencies reviewed" if rock["dependencies_known"] else "Dependency list missing"
            context = (f'<strong>LuaRocks · {_text(role[rock["scope"]])} · {scope}</strong><br>'
                       f'{links}<br>')
        if carton := path.get("carton"):
            scope = "Approved root" if carton["root"] else "Selected distribution"
            context = (f'<strong>Perl · Carton · {scope}</strong><br>'
                       f'Archive path SHA-256 <code>{_text(carton["pathname_sha256"])}</code><br>')
            for step in steps[:24]:
                listing = ", ".join(_text(module, 256) for module in step["carton_modules"])
                if omitted := step["omitted_modules"]:
                    listing += f' and {_text(omitted)} more'
                context += f'Modules · <code>{listing}</code> → <code>{_text(step["purl"], 400)}</code><br>'
        if pod := path.get("cocoapods"):
            scope = "Declared root" if pod["root"] else "Selected spec"
            context = (f'<strong>CocoaPods · {scope}</strong><br>'
                       f'Spec checksum (SHA-1) <code>{_text(pod["spec_sha1"])}</code><br>')
        if deno := path.get("deno"):
            scope = "Approved root" if deno["root"] else "Selected instance"
            if deno["peer"]:
                scope += " · Peer context"
            context = (f'<strong>Deno · {scope}</strong><br>'
                       f'Lock ID SHA-256 <code>{_text(deno["deno_id"])}</code><br>')
            for step in steps[:24]:
                if names := step.get("deno_aliases"):
                    listing = ", ".join(_text(name, 220) for name in names)
                    if omitted := step["omitted_aliases"]:
                        listing += f' and {_text(omitted)} more'
                    context += f'Alias · <code>{listing}</code> → <code>{_text(step["purl"], 400)}</code><br>'
        if opam := path.get("opam"):
            scope = "Switch root" if opam["switch_root"] else "Installed selection"
            if opam["compiler"]:
                scope += " · Compiler package"
            context = (f'<strong>opam · {scope}</strong><br>'
                       f'Package metadata SHA-256 <code>{_text(opam["opam_sha256"])}</code><br>')
        if cabal := path.get("cabal"):
            roles = ", ".join(cabal["roles"]) or "unknown"
            context = (f'<strong>Cabal · {_text(cabal["component"])} · {_text(roles)}</strong><br>'
                       f'Unit <code>{_text(cabal["unit_id"], 256)}</code><br>'
                       f'Source SHA-256 <code>{_text(cabal["source_sha256"])}</code><br>')
            if steps:
                roots = sorted({edge["root_unit_id"] for edge in steps[0]["cabal_edges"]})
                context += f'Local roots on the first step · {_text(", ".join(roots), 500)}<br>'
                if omitted := sum(step["omitted_cabal_edges"] for step in steps):
                    context += (f'{_text(omitted)} additional component links omitted along this path. '
                                'See the project SBOM for all recorded links.<br>')
        if action := path.get("github_action"):
            context = (f'<strong>GitHub Actions · {_text(action["kind"])} · Line {_text(action["line"])}</strong><br>'
                       f'Approved commit <code>{_text(action["commit"])}</code><br>')
            if action["subpath"]:
                context += f'Path <code>{_text(action["subpath"], 256)}</code><br>'
        if gleam := path.get("gleam"):
            scope = {"main": "Main", "dev": "Development", "both": "Main and development"}.get(
                gleam["scope"], "Unknown scope")
            context = (f'<strong>Gleam · {scope}</strong><br>'
                       f'Outer SHA-256 <code>{_text(gleam["outer_sha256"])}</code><br>')
        if "outer_sha256" in path and "rebar_level" not in path:
            context = (f'<strong>Mix production</strong><br>'
                       f'Outer SHA-256 <code>{_text(path["outer_sha256"])}</code><br>')
        if "rebar_level" in path:
            level = path["rebar_level"]
            label = "Direct" if level == 0 else "Transitive"
            context = (f'<strong>{label} · Rebar3 level {_text(level)}</strong><br>'
                       f'Outer SHA-256 <code>{_text(path["outer_sha256"])}</code><br>')
        if port := path.get("vcpkg"):
            features = ", ".join(port["features"]) or "none"
            context = (f'<strong>vcpkg · {_text(port["triplet"])}</strong> · Port version {_text(port["port_version"])}'
                       f'<br>Installed features · {_text(features, 500)}<br>'
                       f'ABI <code>{_text(port["abi"] or "unavailable")}</code><br>')
        if conan := path.get("conan"):
            label = "Build dependency" if conan["context"] == "build" else "Host dependency"
            context = (f'<strong>{label}</strong> · Package ID <code>{_text(conan["package_id"])}</code><br>'
                       f'Package revision <code>{_text(conan["package_revision"])}</code><br>'
                       f'Recipe revision <code>{_text(conan["recipe_revision"])}</code><br>')
        if bioc := path.get("bioconductor"):
            context = (f'<strong>Bioconductor {_text(bioc["release"])} · {_text(bioc["channel"])}</strong><br>'
                       f'Approved index SHA-256 <code>{_text(bioc["index_sha256"])}</code><br>')
        if parents := path.get("locked_parents"):
            listing = ", ".join(_installed_binary(item[adapter]) if adapter else _text(item["purl"], 400)
                                for item in parents)
            if omitted := path.get("omitted_locked_parents"):
                listing += f' and {_text(omitted)} more'
            lock = {"cran": "renv.lock", "generic": "renv.lock", "julia": "Manifest.toml", "npm": "deno.lock"}.get(
                row["purl"].partition(":")[2].partition("/")[0], "mix.lock")
            if "wordpress" in path:
                lock = SNAPSHOTS["wordpress"]
            elif "gleam" in path:
                lock = "manifest.toml"
            elif adapter:
                lock = SNAPSHOTS[adapter]
            elif "purl_selection" in path:
                lock = "purl-inventory.json"
            elif "cocoapods" in path:
                lock = "Podfile.lock"
            elif "carton" in path:
                lock = "cpanfile.snapshot"
            elif "zig" in path:
                lock = "build.zig.zon"
            if "luarocks" in path:
                label = "Parents from the LuaRocks approval"
            elif "shards" in path:
                label = "Parents from approved Shards manifests"
            elif "opam" in path:
                label = "Approved switch parents"
            else:
                label = f"Recorded parents in {lock}"
            context += f'<strong>{label}</strong><br>{listing}<br>'
        if matched:
            context = '<strong>Matched OSV package</strong><br>'
        elif target := path.get("target"):
            context = f'<strong>NuGet target · {_text(target)}</strong><br>'
        elif path.get("scope") == "npm_lockfile" and row["purl"].startswith("pkg:npm/"):
            location = _text(identity.removeprefix("npm-instance:"))
            chain_text = explanation
            if steps:
                chain_text = " → ".join(_text(step["purl"].removeprefix("pkg:npm/"), 180) for step in steps[:24])
                if len(steps) > 24 or path.get("truncated"):
                    chain_text += " → …"
            body.append(f'<div class="path"><strong>npm lockfile</strong><br><code>{chain_text}</code><br>'
                        f'<small>{location}</small><details class="identifiers"><summary>Technical identifiers</summary>'
                        f'<code>{_text(path["scope"])} · {_text(identity)}</code><br><code>{explanation}</code>'
                        '</details></div>')
            continue
        elif scope := path.get("scope"):
            label = "Maven scope" if row["purl"].startswith("pkg:maven/") and scope != "npm_lockfile" else "Scope"
            context += f'<strong>{label} · {_text(scope)}</strong><br>'
        body.append(f'<div class="path">{context}<code>{explanation}</code><br><small>{_text(identity)}</small></div>')
    if not paths:
        body.append('<p>Path unavailable</p>')
    if len(paths) > 10:
        body.append('<p>Showing 10 paths. See findings.json for the full list.</p>')
    selected_ref = None
    if npm and npm["installation_id"] and npm["manifest"] == row["manifest"] and npm["component_ref"] in refs:
        selected_ref = npm["component_ref"]
    body.append(_reviewed_static_html(row, selected_ref))
    body.append(_test_evidence(row.get("test_evidence")))
    if risk:
        recommendation = "Current recommendation" if recheck else "Original recommendation"
        body.append(f'<div class="label">{recommendation}</div>' + _tag(risk["fix_status"]))
        detail = risk.get("mitigation")
        matched = _review_matches(row, risk)
        if matched or risk["next_action"]["kind"] not in ("verify_mitigation", "review_expired_mitigation"):
            body.append('<p>' + _words(risk["next_action"]["kind"]).capitalize() + '</p>')
        if matched:
            body.append('<details class="mitigation-review"><summary>Review temporary protection</summary>')
            body.append(f'<p>Mitigation {_tag(risk["mitigation_status"])} · {_text(detail.get("owner") or "Owner unavailable")} '
                        f'· review by {_text(detail.get("review_by") or "unavailable")}</p>')
            body.extend(f'<p>{_text(item)}</p>' for item in detail.get("measures", [])[:10])
            body.append('</details>')
        elif detail or risk.get("fix_status") == "no_fix_available":
            body.append("<p>No matching mitigation review for these installations. Keep the risk open.</p>")
    if not recheck:
        body.append(_finding_note(row, refs, selected))
    body.append('</div></details>')
    return "".join(body)


_SKIP_HELP = {
    "unsupported_or_missing_lock": "Provide a supported lockfile matching this manifest and rescan.",
    "linked_entry_skipped": "Provide a reviewed regular file inside the checkout.",
    "depth_limit": "Scan the affected subtree separately.",
    "not_regular_file": "Check that the dependency input is a regular file.",
    "directory_read_error": "Check directory permissions and repeat discovery.",
    "conan_approved_graph_required": "Provide an approved Conan graph before scanning.",
    "vcpkg_approved_status_required": "Provide the approved vcpkg status before scanning.",
    "julia_alternate_environment": "Check which Julia project and manifest belong together.",
}


def _skip_detail(index, gap):
    reason = str(gap["reason"])
    action = _SKIP_HELP.get(reason, "Review this input and its discovery reason in summary.json.")
    return (f'<div class="row" id="skipped-input-{index}"><code>{_text(gap["path"])}</code>'
            f'<code>{_text(reason)}</code><span>{action}</span></div>')


def _section(parts, rows, budget, reference):
    """Keep complete, well-formed cards within a UTF-8 byte budget."""
    for index, detail in enumerate(rows):
        budget -= len(detail.encode("utf-8"))
        if index >= _LIMIT or budget < 0:
            parts.append(f'<p>Display limit reached. See {reference} for the complete list.</p>')
            break
        parts.append(detail)


def _finding_identity(item):
    advisory = f'<strong>{_text(item["cve"])}</strong>' if item.get("cve") else ""
    return (f'<div>{advisory}<code>{_text(item["purl"])}</code>'
            f'<small>{_text(item["manifest"])}</small></div>')


def _watch_hints(values):
    if not values:
        return "No hint"
    return ", ".join(_text(value, 80) for value in values[:5]) + ("…" if len(values) > 5 else "")


def _hint_versions(values):
    """Keep versions whole. A clipped suffix could identify a different release."""
    if not values:
        return "<small>None listed</small>"
    entries = []
    budget = 64 * 1024
    for version in islice(values, 128):
        if len(version) > 8192:
            break
        entry = f"<code>{html.escape(version)}</code>"
        budget -= len(entry.encode("utf-8"))
        if budget < 0:
            break
        entries.append(entry)
    if len(entries) < len(values):
        entries.append(f"<small>Showing {len(entries)} of {len(values)} hints. See watch.json.</small>")
    return "".join(entries)


def _change(event, matched=()):
    kind = event["kind"] if event["kind"] in WATCH_LABELS else "other"
    label = WATCH_LABELS.get(kind, "Other change")
    marker = '<small class="tag">Policy match</small>' if kind in matched else ""
    if kind == "severity_changed":
        detail = f'{_tag(event["previous_severity"])} → {_tag(event["severity"])}'
    elif kind == "go_import_match":
        detail = f'Matching packages · {_text(event["previous_import_count"])} → {_text(event["import_count"])}'
    elif kind == "fix_hints_changed":
        previous, current = event["previous_fix_hints"], event["fix_hints"]
        if not previous:
            title = "First fix hint reported" if len(current) == 1 else "First fix hints reported"
        elif not current:
            title = "Fix hints no longer listed"
        else:
            title = "Suggested fix versions changed"
        return (f'<article class="row watch-event" data-kind="{kind}" aria-label="{label}">'
                f'<div><strong>{title}</strong>{marker}<dl class="hint-versions">'
                f'<dt>Previous</dt><dd>{_hint_versions(previous)}</dd>'
                f'<dt>Current</dt><dd>{_hint_versions(current)}</dd></dl>'
                f'<small>Fix hints are unverified. The risk remains open.</small></div>{_finding_identity(event)}</article>')
    elif kind == "release_metadata_available":
        detail = f'<code>{_text(event["target_purl"])}</code>Test this version on a fresh checkout.'
    elif kind == "mitigation_expired":
        detail = "Review the mitigation and confirm whether it remains effective."
    elif kind == "advisory_unconfirmed":
        detail = "The earlier risk remains open."
    elif kind == "new_advisory":
        detail = "Advisory hint · " + _watch_hints(event["fix_hints"])
    else:
        detail = "See watch.json for details."
    return (f'<article class="row watch-event" data-kind="{kind}"><div><strong>{label}</strong>{marker}'
            f'<p>{detail}</p></div>{_finding_identity(event)}</article>')


def _unconfirmed(row):
    return ('<article class="row unconfirmed-finding"><div>Open risk'
            f'<p>Last reported severity {_tag(row.get("severity", "unavailable"))}</p></div>'
            f'{_finding_identity(row)}</article>')


def _watch_overview(parts, summary, watch):
    events, pending = watch["events"], summary["unconfirmed"]
    if summary.get("inventory_precedes_update"):
        parts.append('<p class="panel">This inventory predates an applied change. '
                     'Scan the updated checkout to replace it.</p>')
    parts.append('<p id="watch-scope">DepReach rechecked the versions in a saved software bill of materials. '
                 'The checkout was not scanned or changed. No application tests ran and no pull requests '
                 'were created or updated. Runtime reachability was not assessed.</p>'
                 '<div class="stats" id="watch-summary">')
    for label, count in (("Versions checked", summary["versions_checked"]), ("Current findings", summary["findings"]),
                         ("Changes", len(events)), ("Unconfirmed findings", len(pending))):
        parts.append(f'<div><small>{label}</small><strong>{_text(count)}</strong></div>')
    parts.append('</div>')
    if verified := watch.get("previous_risk_sha256"):
        names = " and ".join(key.upper() for key in ("kev", "epss") if key in verified)
        parts.append(f'<p id="watch-risk-replay">Previous {names} evidence reproduced from the original snapshots.</p>')
    if previous := watch.get("previous_advisories"):
        kind = "local PURL" if previous.get("source") == "purl" else "OSV"
        parts.append(f'<p id="watch-replay">Previous {kind} snapshot replayed · '
                     f'Versions checked {_text(previous["versions_checked"])} · '
                     f'Findings reproduced {_text(previous["findings"])}</p>')
    if summary["coverage"] != "complete_for_inputs":
        parts.append('<p>Coverage is partial. Review the saved inventory and lookup gaps below.</p>')
    matched = ()
    if policy := watch.get("event_policy"):
        selected = policy["fail_on_event"]
        kinds = [label for kind, label in WATCH_LABELS.items() if kind in selected]
        scope = "All changes" if "any" in selected else ", ".join(kinds) or "No event types selected"
        matched = policy["matched"]
        count = sum(matched.values())
        parts.append(f'<section class="panel" id="watch-policy"><h2>Event policy</h2>'
                     f'<p>{scope} · <strong>{count} matched</strong></p>')
        if summary["exit_code"] == 3:
            parts.append('<p>Check incomplete. Review gaps and unconfirmed findings before acting on changes.</p>')
        elif summary["exit_code"] == 1:
            parts.append('<p>CI stopped on the marked changes. Save this report for the next recheck.</p>')
        elif policy["require_complete"]:
            parts.append('<p>Coverage check passed.</p>')
        parts.append('</section>')
    signals = summary.get("risk", {})
    if signals:
        _risk_overview(parts, signals, False)
    parts.append(_sources(summary, risk_sources=signals.get("sources")))
    parts.append('<section id="watch-changes" class="section"><h2>Changes since the previous report</h2>'
                 '<div class="panel">')
    if events:
        if matched:
            # Keep actionable changes on screen even when the display is truncated.
            events = sorted(events, key=lambda event: event["kind"] not in matched)
        _section(parts, (_change(event, matched) for event in events), 1_200_000, "watch.json")
    else:
        parts.append('<p>No changes were observed in the available evidence.</p>')
    parts.append('</div></section>')
    if pending:
        parts.append('<section id="watch-unconfirmed" class="section"><h2>Unconfirmed findings still open</h2>'
                     '<p>The provider could not confirm these earlier findings. Check the original advisories '
                     'before closing any risk.</p><div class="panel">')
        _section(parts, map(_unconfirmed, pending), 1_000_000, "summary.json")
        parts.append('</div></section>')


def _risk_overview(parts, signals, new_only):
    sources = signals["sources"]
    parts.append('<section id="risk-summary" class="panel"><div class="bar">')
    if signals.get("coverage"):
        parts.append(f'<span>CVE coverage {_tag(signals["coverage"])}</span>')
    for key, label in (("kev", "KEV matches"), ("epss", "Findings with EPSS")):
        if key in sources:
            parts.append(f'<span>{label} <strong>{_text(signals[key + "_findings"])}</strong></span>')
            if sources[key].get("stale"):
                parts.append(f'<span class="tag partial">{key.upper()} snapshot is stale</span>')
    parts.append(f'<span>Without a mapped CVE <strong>{_text(signals["unmapped_findings"])}</strong></span>')
    if signals.get("missing_scores"):
        parts.append(f'<span>Missing EPSS scores <strong>{_text(signals["missing_scores"])}</strong></span>')
    if signals.get("fail_on_kev"):
        state = "triggered" if signals.get("triggered") else "not_triggered"
        scope = " for new findings and instances" if new_only else ""
        parts.append(f'<span>KEV policy{scope} {_tag(state)}</span>')
    parts.append('</div><p class="sub">Counts cover all findings. KEV and EPSS help prioritize review. '
                 'They do not establish reachability.</p></section>')


def _delivery_note(summary):
    delivery = summary.get("delivery") or {}
    status = delivery.get("status")
    if status == "unchanged":
        return "Existing draft reused."
    if status == "blocked":
        advice = {
            "coverage_incomplete": "Complete inventory coverage and rescan before delivery.",
            "base_changed_rescan_required": "The base changed. Rescan the current revision.",
            "unverified_change": "Verify the proposed change against the original inputs.",
            "delivery_unavailable": "Check draft delivery availability.",
        }
        return advice.get(str(delivery.get("reason")), "Draft delivery blocked. Review the delivery checks.")
    if not delivery and summary.get("verification") in ("failed", "blocked"):
        return "No delivery recorded. Review failed or blocked project checks."
    return ""


def _policy_outcome(summary):
    policy = summary["policy"]
    signals = summary.get("risk") or {}
    supply = summary.get("supply_chain") or {}
    if policy["triggered"] or signals.get("triggered") or supply.get("triggered"):
        return "Policy triggered"
    if policy["fail_on"] == "never" and not signals.get("fail_on_kev") and not supply.get("fail_on"):
        return "Observation only. Finding thresholds are off. This does not authorize a release."
    return "No policy trigger recorded"


def _severity_matches(summary, rows):
    from scripts.ci import _matches_policy

    policy = summary["policy"]
    if (not policy["triggered"] or policy.get("new_only") or len(rows) != summary["findings"]
            or policy["fail_on"] not in ("any", "high", "critical")):
        return []
    return [i for i, row in enumerate(rows) if _matches_policy([row], policy["fail_on"])]


def _review_deadline(value, today):
    if value is None or value == "":
        return "missing"
    if not isinstance(value, str):
        return "invalid"
    try:
        deadline = date.fromisoformat(value)
    except ValueError:
        return "invalid"
    if deadline.isoformat() != value:
        return "invalid"
    if deadline < today:
        return "expired"
    return "due today" if deadline == today else "upcoming"


def _review_control(control, today=None):
    today = today or datetime.now(timezone.utc).date()
    value = control.get("review_by")
    state = _review_deadline(value, today)
    deadline = _text(value) if state not in ("missing", "invalid") else "unavailable"
    evidence = control.get("rule_sha256")
    fingerprint = evidence if isinstance(evidence, str) and re.fullmatch("[0-9a-f]{64}", evidence) else "unavailable"
    return (f'<p>Review by {deadline} ({state} as of {today.isoformat()} UTC). '
            'Check the original finding for the recorded mitigation owner.</p>'
            f'<p>Rule SHA-256 <code>{fingerprint}</code></p>')


def _control_progress(control):
    if control.get("reason") == "control_inputs_changed":
        return ("No temporary control was applied. Changed inputs superseded this proposal. "
                "Rebuild it from the current revision and retain the original finding.")
    if control.get("status") in ("verified", "applied") and control.get("project_tests") == "passed":
        return "Control tests passed. An independent rescan is pending. The advisory remains open."
    if control.get("status") == "blocked":
        return "No temporary control was applied. Retain the original finding and review the blocker."
    return "The proposed control is unverified. Check it against the current revision. The advisory remains open."


def _verification_step(summary):
    control = summary.get("mitigation_control") or {}
    reasons = summary.get("verification_reasons") or []
    if any(isinstance(r, str) and r.endswith("_inputs_changed") for r in [*reasons, control.get("reason")]):
        return "Inputs changed since the last scan. Run a fresh scan before comparing the candidate."
    outcome = summary.get("verification")
    if outcome == "failed":
        return "Keep the original and inspect the candidate failure before retrying."
    if outcome != "passed":
        return "Confirm a passing baseline on unchanged inputs before comparing the candidate."
    if control:
        return "Risk remains open. Verify the temporary control separately and rescan all copies."
    return "Independently rescan all copies to confirm the result. Passing tests do not authorize a change."


def _ci_overview(parts, summary, applied, scan_details, today):
    signals = summary.get("risk") or {}
    policy = "triggered" if summary["policy"]["triggered"] else summary["policy"]["fail_on"]
    supply = summary.get("supply_chain")
    policy_label = "Severity policy" if signals.get("fail_on_kev") or supply else "Policy"
    parts.append('<p class="sub">Inventory matches identify affected versions. Runtime reachability was not assessed.</p>')
    scan_details.append('<div class="stats">')
    for label, count in (("Scanned inputs", summary["projects_scanned"]), ("Versions checked", summary["versions_checked"]),
                         ("Findings", summary["findings"]), ("Skipped inputs", len(summary["skipped"]))):
        scan_details.append(f'<div><small>{label}</small><strong>{_text(count)}</strong></div>')
    delivery = summary.get("delivery", {})
    status = delivery.get("status", "not_run")
    draft = _tag(status if status in ("created", "updated", "unchanged", "blocked", "not_run") else "unknown")
    if type(delivery.get("pull_request")) is int and status in ("created", "updated", "unchanged"):
        draft += f' #{_text(delivery["pull_request"])}'
    if note := _delivery_note(summary):
        parts.append(f'<p class="delivery-note">{note}</p>')
    scan_details.append(f'</div><div class="bar"><span>{policy_label} {_tag(policy)}</span>')
    if supply:
        state = "triggered" if supply["triggered"] else "enabled" if supply["fail_on"] else "off"
        if supply["fail_on"] and supply["coverage"] != "complete_for_inputs":
            state = "incomplete"
        scan_details.append(f'<span>Supply chain policy {_tag(state)}</span>')
    scan_details.append(f'<span>Application tests {_tag(summary.get("verification", "not_run"))}</span>'
                 f'<span>Files written {_tag(len(applied))}</span><span>Draft PR {draft}</span></div>')
    if checks := summary.get("python_checks") or summary.get("node_checks") or summary.get("go_checks"):
        parts.append(f'<p>Both copies passed the same {_text(checks["tests"])} tests '
                     f'with {_text(checks["profile"])}.</p>')
        if summary.get("go_checks"):
            parts.append(f'<p>Go {_text(checks["toolchain"])} · Checked module versions against '
                         'the approved local proxy in separate offline containers.</p>')
    if control := summary.get("mitigation_control"):
        outcome = _control_progress(control)
        parts.append(f'<section class="panel"><h2>Temporary control {_tag(control["status"])}</h2>'
                     f'<p>Project tests {_tag(control["project_tests"])} · effect {_tag(control["effect"])}</p>'
                     f'<p>{outcome} A configuration change cannot prove runtime protection.</p>')
        if control.get("reason"):
            parts.append(f'<p>Change stopped · {_words(control["reason"])}</p>')
        parts.append(_review_control(control, today))
        parts.append('</section>')
    if change := summary.get("migration"):
        parts.append(f'<section class="panel"><h2>Python API migration {_tag(change.get("status"))}</h2>')
        if change.get("reason"):
            parts.append(f'<p>Update stopped · {_words(change["reason"])}</p>')
        if change.get("edits"):
            parts.append(f'<p><code>{_text(change["file"])}</code> · '
                         f'{_text(change["purl"])} → {_text(change["target_purl"])}</p><ol>')
            for edit in change["edits"][:20]:
                parts.append(f'<li>Line {_text(edit["line"])} · <code>{_text(edit["before"])}</code> → '
                             f'<code>{_text(edit["after"])}</code></li>')
            parts.append('</ol><p>See migration.json for all positions and regression.py for the extra test.</p>')
        parts.append('</section>')
    if summary.get("mitigation_control") or summary.get("verification") or any(
            project.get("update") == "proposed" for project in summary.get("projects", [])):
        parts.append(f'<p class="verification-step">{_verification_step(summary)}</p>')
    reasons = summary.get("verification_reasons")
    if isinstance(reasons, list) and reasons:
        parts.append(f'<p class="verification-reasons">Verification stopped · {_reasons(reasons)}</p>')
    if signals:
        _risk_overview(parts, signals, summary["policy"].get("new_only"))
    sources = _sources(summary, risk_sources=signals.get("sources"))
    (parts if signals else scan_details).append(sources)
    if summary.get("comparison"):
        comparison = summary["comparison"]
        parts.append('<div class="panel">Compared with base · ' + ' · '.join(
            f'{_text(comparison[key])} {_words(key)}' for key in
            ("new", "added_instances", "resolved", "unchanged", "uncertain", "coverage_regressions")) + '</div>')


def _supply_overview(parts, supply):
    from scripts.ci_supply import label as manager_label
    labels = {"integrity_removed": "Strong integrity no longer confirmed",
              "integrity_changed": "Integrity changed for the same version",
              "source_changed": "Source changed", "install_script_added": "New install script flag"}
    advice = {
        "integrity_removed": "Restore a verified digest before installing this version.",
        "integrity_changed": "Compare the artifact against an independently trusted copy.",
        "source_changed": "Confirm the registry and artifact location with the package owner.",
        "install_script_added": "Review the package's install hooks before permitting execution.",
    }
    counts = supply["summary"]
    noun = "change" if counts["events"] == 1 else "changes"
    parts.append('<section id="supply-chain" class="section"><h2>Supply chain changes</h2>'
                 '<div class="panel"><div class="bar">'
                 f'<strong>{counts["events"]} {manager_label(counts)} {noun}</strong>{_tag(counts["coverage"])}</div>'
                 '<p>Review lockfile metadata against the trusted base. Changes alone do not establish compromise.</p>')
    if counts["provider"] in ("pnpm", "mixed"):
        parts.append('<p>pnpm checks declarations once per package version across importers and peer contexts. '
                     'An implicit source identifies no registry. Install scripts are outside this check.</p>')
    if counts["gaps"]:
        parts.append(f'<p>Comparison gaps · {_reasons(counts["gaps"])}</p>')

    def row(event):
        label = labels[event["kind"]]
        pnpm = event["manifest"].split("/")[-1] == "pnpm-lock.yaml"
        if pnpm and event["kind"] == "source_changed":
            label = "Tarball declaration changed"
        old = event["previous_purl"]
        previous = _text(old) + " → " if old and old != event["purl"] else ""
        return (f'<article class="row watch-event"><div><strong>{label}</strong>'
                f'<code>{previous}{_text(event["purl"])}</code><p class="sub">{advice[event["kind"]]}</p></div>'
                f'<div><code>{_text(event["manifest"])}</code>'
                f'<code>{"Shared version declaration" if pnpm else _text(event["location"])}</code></div></article>')

    _section(parts, map(row, supply["events"]), 1_000_000, "supply-chain.json")
    parts.append('</div></section>')


def _comparison_gaps(parts, diff):
    """Keep earlier risks visible even when the new scan has no matches."""
    uncertain = diff.get("uncertain", [])
    gaps = diff.get("coverage_regressions", [])
    if not uncertain and not gaps and diff.get("same_source") is not False:
        return
    parts.append('<section id="comparison-gaps" class="section"><h2>Comparison needs review</h2>'
                 '<div class="panel">')
    if diff.get("same_source") is False:
        parts.append('<p>Scan both revisions against the same advisory snapshot.</p>')
    if gaps:
        parts.append('<p>Restore the missing inputs or match the scan settings, then compare again. '
                     'Use <code>--require-complete</code> to require full coverage of supported inputs.</p>')
        _section(parts, (f'<p class="row"><code>{_text(item["manifest"] or "Whole scan")}</code>'
                         f' · {_words(item["reason"])}</p>' for item in gaps), 100_000, "diff.json")
    if uncertain:
        parts.append('<p>Keep uncertain baseline findings open. Review current findings below '
                     'before treating them as newly introduced.</p>')

        def card(row):
            side = "Baseline" if row["diff_side"] == "base" else "Current"
            return (f'<article class="row unconfirmed-finding">{_finding_identity(row)}'
                    f'<div>{_tag(side)} {_words(row["diff_reason"])}</div></article>')

        _section(parts, map(card, uncertain), 400_000, "diff.json")
    parts.append('<p class="sub">See diff.json for the complete comparison.</p></div></section>')


def _context_changes(parts, diff):
    """Make the exact location behind an instance-only failure visible in CI."""
    added, removed = diff["added_instances"], diff["removed_instances"]
    if not added and not removed:
        return

    def card(row, state):
        route = row.get("dependency_path") or {}
        if "target" in route:
            where = "NuGet target · " + _text(route["target"])
        elif "scope" in route and row["purl"].startswith("pkg:maven/") and route["scope"] != "npm_lockfile":
            steps = route["steps"]
            where = "Maven path · " + " → ".join(
                f'<code>{_text(s["purl"], 160)}</code> ({_text(s["scope"])}'
                + (", optional" if s["optional"] == "true" else "") + ")" for s in steps[:8])
            if len(steps) > 8:
                where += " → … (see diff.json)"
        elif row["purl"].startswith("pkg:npm/"):
            where = "npm installation · " + _text(row["component_ref"].removeprefix("npm-instance:"))
        else:
            where = "Installation · " + _text(row["component_ref"])
        return (f'<div class="row"><div class="bar">{_tag(state)} {_tag(row.get("severity"))} '
                f'<strong>{_text(row.get("cve"))}</strong></div>'
                f'<code>{_text(row["purl"])}</code><p>{where}</p>'
                f'<small>{_text(row["manifest"])}</small></div>')

    parts.append('<section id="instance-changes" class="section"><h2>Changes to affected instances</h2>'
                 '<div class="panel"><p>These findings exist in both scans. A new location can trigger '
                 'the new-only gate. A removed location does not close the finding.</p>')
    cards = (card(row, state) for state, group in (("Added", added), ("Removed", removed)) for row in group)
    _section(parts, cards, 500_000, "diff.json")
    parts.append("</div></section>")


def _npm_chain(data):
    if not data["installation_id"]:
        return ""
    counts = data["counts"]
    body = [f'<p>Selected installation <code>{_text(data["installation_id"])}</code></p>']
    body.append('<button type="button" id="next-installation" hidden>Next matching finding</button>'
                '<span role="status" id="jump-status"></span>')
    if data["wrapper_chain"]:
        body.append("<ol>")
        for step in data["wrapper_chain"]:
            label = "Local call" if step["kind"] == "local_call" else "Package call"
            body.append(f'<li>{label} · line {step["line"]} · <code>{_text(step["file_id"])}</code></li>')
        body.append("</ol>")
    if data.get("remaining"):
        body.append(f'<p>Selected version unchanged and still affected. Matching installations '
                    f'at this version in the second scan · {data["remaining"]}. Other versions remain unassessed.</p>')
    elif data.get("after_sha256"):
        body.append("<p>Comparison inconclusive. Verify the selected installation and all remaining copies.</p>")
    if not counts["direct"]:
        body.append("<p>Missing step · direct call to this installation.</p>")
    elif "wrapper_unresolved" in data["gaps"]:
        body.append("<p>Missing step · verified local wrapper binding.</p>")
    elif not counts["reviewed_targets"]:
        body.append("<p>Missing step · reviewed advisory target.</p>")
    return "".join(body)


def _npm_details(data):
    from scripts.npm_call_diagnostics import _GUIDE

    gaps = data["gaps"]
    body = []
    if gaps:
        action = next((_GUIDE[g] for g in gaps if g in _GUIDE),
                      "Review the selected installation and verify the missing evidence.")
        body.append(f'<p>Analysis is incomplete. {_text(action)}</p>')
    body.append('<details><summary>Evidence and analysis limits</summary>')
    body.append(f'<p>Workflow revision <code>{_text(data.get("workflow_revision", "unavailable"))}</code></p>')
    for key in ("profile", "project_id", "summary_sha256", "source_sha256", "capture_provider", "selection_reason", "after_sha256"):
        if data.get(key):
            body.append(f'<p>{key} <code>{_text(data[key])}</code></p>')
    for step in data["wrapper_chain"]:
        body.append(f'<p>source_sha256 <code>{_text(step["source_sha256"])}</code></p>')
    body.extend(f'<code>{_text(gap)}</code> ' for gap in gaps)
    return "".join(body) + "</details>"


def _npm_panel(data):
    counts = data["counts"]
    return ('<section class="panel" id="npm-usage"><h2>Application usage</h2>'
            f'<p>Project {_text(data["project"])} · {_text(data["profile"])} · {_text(data["status"])}</p>'
            f'<p>Source files captured {counts["captured"]} of {counts["discovered"]} · '
            f'Modules parsed {counts["parsed"]} of {counts["captured"]}</p>'
            f'<p>Direct package calls {counts["direct"]} · Parent-only hints {counts["parent_only"]} '
            f'· Reviewed targets {counts["reviewed_targets"]}</p>'
            '<p>Package counts represent installations per file. Static calls alone do not prove '
            'an advisory target or runtime exposure.</p>' + _npm_chain(data) + _npm_details(data) + '</section>')


def write_report(output, summary, rows, *, watch=None, supply=None, diff=None, npm=None, assets=None, review_date=None):
    """Render bounded finding details. JSON remains the complete record."""
    source = summary.get("advisories", {})
    applied = set(summary["applied"])
    recheck = watch is not None
    title = "Saved SBOM recheck" if recheck else "Dependency review"
    csp = (f"default-src 'none'; script-src 'sha256-{_hash(_SCRIPT)}'; "
           f"style-src 'sha256-{_hash(_STYLE)}'; base-uri 'none'; form-action 'none'")
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
             f'<meta http-equiv="Content-Security-Policy" content="{csp}">',
             '<meta name="viewport" content="width=device-width, initial-scale=1">',
             f'<title>DepReach · {title}</title><style>{_STYLE}</style></head><body>',
             f'<header><div><span class="brand">{_LOGO}</span>',
             f'<small>{_text(source.get("source","unknown").upper())} · {_text(source.get("mode"))}</small></div></header>',
             f'<main><div class="title"><h1>{title}</h1>',
             f'<div class="bar">{_tag(summary["status"])} {_tag(summary["coverage"])}</div></div>']
    if not recheck and summary.get("evidence_provenance"):
        receipt = summary["evidence_provenance"]
        parts.append(f'<p>Approved evidence verified · Build <code>{_text(receipt["run_id"])}</code> · '
                     f'Revision <code>{_text(receipt["revision"])}</code>. '
                     'Input hashes match the approval. Runtime conditions remain unverified.</p>')
    if summary.get("project_directory"):
        parts.append(f'<p>Project scope · <code>{_text(summary["project_directory"])}</code>. '
                     'This report covers one service only.</p>')
    if recheck:
        _watch_overview(parts, summary, watch)
    else:
        today = review_date or datetime.now(timezone.utc).date()
        blockers = _severity_matches(summary, rows)
        count = f"Severity blockers: {len(blockers)}." if blockers else ""
        parts.append(f'<section class="panel" id="scan-decision" tabindex="-1"><h2>{_policy_outcome(summary)}</h2>'
                     f'<p>Coverage {_tag(summary["coverage"])} Exit code {_text(summary.get("exit_code", "unavailable"))} {count}</p>')
        if _policy_outcome(summary) == "Policy triggered":
            parts.append('<p>Optional AI advice cannot clear this block. If advice is unavailable, skipped '
                         'or from another revision, review the original findings and coverage, verify every '
                         'affected installation and rerun the same policy on the candidate.</p>')
        navigation = len(parts)
        parts.append("")
        parts.append("</section>")
        scan_details = []
        _ci_overview(parts, summary, applied, scan_details, today)
        if diff:
            _comparison_gaps(parts, diff)
            _context_changes(parts, diff)
        if supply:
            _supply_overview(parts, supply)
    inventory_details = []
    if recheck:
        inventory_details.append('<h2 class="section">Saved inventory</h2>')
    inventory_details.append('<div class="panel">')
    risks = {_risk_key(row["manifest"], row["purl"], row["cve"]): None for row in islice(rows, _LIMIT)}
    proposals = {(name, purl): None for name, purl, _ in risks}
    projects = (_project(output, p, applied, risks, proposals, recheck=recheck, assets=assets) for p in summary["projects"])
    skipped = (_skip_detail(index, gap) for index, gap in enumerate(summary["skipped"]))
    errors = (f'<div class="row">{_tag("error")} {_text(error["stage"])} · {_text("delivery_blocked" if error["stage"] == "delivery" else error["kind"])}</div>'
              for error in summary["errors"])
    for error in summary["errors"]:
        if error.get("kind") == "RepositoryEntryLimit" and type(error.get("limit")) is int:
            inventory_details.append(f'<p>Repository walk exceeded {error["limit"]:,} entries. Scan a clean checkout.</p>')
    _section(inventory_details, chain(errors, projects, skipped), 1_000_000 if recheck else 1_500_000, "summary.json")
    if summary["skipped"]:
        first = summary["skipped"][0]
        reason = str(first["reason"])
        guidance = _SKIP_HELP.get(reason, "Review this input and its discovery reason in summary.json.")
        link = ('<a href="#skipped-input-0">View inventory entry</a>'
                if any(line.startswith('<div class="row" id="skipped-input-0">') for line in inventory_details)
                else "See summary.json for the complete inventory.")
        parts.append(f'<p>Partial scan. First skipped input <code>{_text(first["path"])}</code> '
                     f'(<code>{_text(reason)}</code>). {guidance} {link}</p>')
    if not summary["projects"] and not summary["skipped"]:
        inventory_details.append("<p>No supported dependency inputs were scanned.</p>")
    inventory_details.append('</div>')
    if recheck:
        parts.extend(inventory_details)
        parts.append('<section id="watch-current">')
    else:
        parts.append(_overview(summary, rows))
        parts.append(_review_queue(rows, risks, today))
        if npm is not None:
            parts.append(_npm_panel(npm))
    label = "Current findings" if recheck else "Findings"
    parts.append('<div class="findings-list"><div class="findings-head">')
    parts.append(f'<div class="title findings-title"><h2>{label}<small id="count" aria-live="polite"></small></h2>')
    if rows:
        note = ("SARIF includes only current findings. Verify any update on a fresh checkout." if recheck else
                "Original risks remain open here, even after a successful proposal rescan or write.")
        kev_filter = ""
        if not recheck and (summary.get("risk") or {}).get("kev_findings"):
            kev_filter = '<label><input id="kev-only" type="checkbox">KEV matches only</label>'
        fix_options = "".join(f'<option value="{key}">{label}</option>' for key, label in _FIX_LABELS.items())
        parts.append('<div class="filters" hidden><input type="search" id="search" aria-label="Search findings" '
                     'placeholder="Package, advisory or file"><select id="level" aria-label="Severity">'
                     '<option value="">All severities</option><option>CRITICAL</option><option>HIGH</option>'
                     '<option>MEDIUM</option><option>LOW</option><option>UNKNOWN</option></select>'
                     '<select id="relation" aria-label="Dependency relationship"><option value="">All dependencies</option>'
                     '<option value="direct">Direct</option><option value="transitive">Transitive</option>'
                     '<option value="mixed">Mixed</option><option value="unknown">Unknown</option></select>'
                     f'<select id="fix" aria-label="Fix status"><option value="">All fix statuses</option>{fix_options}</select>'
                     '<select id="usage" aria-label="Application usage"><option value="">All usage evidence</option>'
                     '<option value="reviewed">Reviewed static path</option><option value="package">Package call only</option>'
                     '<option value="missing">Missing or unsupported target evidence</option></select>'
                     f'{kev_filter}<button type="button" id="clear">Reset</button></div></div>'
                     '<div class="columns" aria-hidden="true"><span>Package</span><span>Installed</span>'
                     '<span>Advisory</span><span>Dependency</span><span>Severity</span><span>Fix status</span></div></div>'
                     '<p id="no-match" class="panel" hidden>No displayed findings match these filters.</p>')
    else:
        parts.append('</div></div>')
        if recheck and summary["unconfirmed"]:
            parts.append('<p class="panel">All earlier unconfirmed findings remain open. See the list above.</p>')
        elif diff and (diff.get("uncertain") or not diff.get("comparable", True)):
            parts.append('<p class="panel">Check scan errors and coverage. '
                         '<a href="#comparison-gaps">Review the comparison</a> before closing earlier findings.</p>')
        elif summary["errors"] or not summary["versions_checked"] or (recheck and summary["status"] == "incomplete"):
            parts.append('<p class="panel">No results to display. Check scan errors and coverage.</p>')
        else:
            parts.append('<p class="panel">No matches for the versions checked against this source.</p>')
    selected = None
    if npm and npm["installation_id"] and npm["counts"]["direct"]:
        selected = npm["manifest"], npm["component_ref"]
    first = blockers[0] if not recheck and blockers else None
    cards = (_finding(row, risks.get(_risk_key(row["manifest"], row["purl"], row["cve"])),
                      proposals.get((row["manifest"], row["purl"])), applied, recheck=recheck,
                      selected=selected, npm=npm, blocker=index == first) for index, row in enumerate(rows))
    start = len(parts)
    _section(parts, cards, 4_000_000 if recheck else 6_000_000, "findings.json")
    if not recheck and _policy_outcome(summary) == "Policy triggered":
        if first is not None and len(parts) > start + first and 'id="first-blocker"' in parts[start + first]:
            parts[navigation] = ('<a id="jump-blocker" href="#first-blocker">First severity blocker</a>'
                                 '<span id="jump-message" role="status"></span>')
        else:
            parts[navigation] = "<p>Blocking finding unavailable. Review the policy scope and findings.json.</p>"
    parts.append('</div>')
    if rows:
        parts.append(f'<p class="sub findings-note">{note}</p>')
    if recheck:
        parts.append('</section>')
    else:
        parts.extend(scan_details)
        parts.append('<details class="technical"><summary>Inventory and update status</summary>')
        parts.extend(inventory_details)
        parts.append('</details>')
    parts.append('<footer>DepReach · See summary.json for input hashes and policy details.</footer></main>'
                 f'<script>{_SCRIPT}</script></body></html>')
    if npm is not None:
        return "".join(parts).encode("utf-8")
    with atomic_output(output / "index.html") as temporary:
        temporary.write_bytes("".join(parts).encode("utf-8"))
