// Generates calc_cases.tsv, the numeric cross-check table of calculator.rs.
//
//   node gen_calc_cases.js > calc_cases.tsv
//
// Each random expression is built as a small AST and printed twice: once in the varSetNumber
// expression syntax (`abs(x)`, `max(a,b)`, unary signs, `pi()`) and once as fully parenthesised
// JavaScript (`Math.abs(x)`, `(0 - x)`) that node evaluates with its own arithmetic. Only the
// numeric result is used; nothing of the official engine runs here. Columns:
//   kind (x = compare as JS String(number), a = compare with tolerance), expression, expected
// where expected is String(result) or "Math error" when the result is NaN.
// A unary sign never starts the left operand of `* / %` without parentheses, so the printed
// expression and the JS mirror have the same evaluation structure (including the sign of zero).

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = mulberry32(20261230);
const pick = (a) => a[Math.floor(rnd() * a.length)];
const chance = (p) => rnd() < p;

const LITS = ['0', '1', '2', '3', '4', '5', '7', '9', '10', '12', '20', '100', '0.5', '2.25', '3.75', '10.125', '.5', '5.',
  '1e3', '2.5e-2', '1e+2', '0x1f', '0xff', '0b101', '0o17', '1e-3', '0.1', '0.2', '0.3', '1e21', '6.02e23'];
const APPROX = new Set(['pow', 'sin', 'cos', 'tan', 'atan', 'asin', 'acos', 'log', 'pi', 'e']);

let approx = false;
function gen(d) {
  if (d <= 0 || chance(0.25)) return { t: 'num', s: pick(LITS) };
  const r = rnd();
  if (r < 0.46) return { t: 'bin', op: pick(['+', '-', '*', '/', '%', '+', '-', '*']), l: gen(d - 1), r: gen(d - 1) };
  if (r < 0.58) return { t: 'neg', x: atom(d - 1) };
  if (r < 0.68) return { t: 'group', x: gen(d - 1) };
  const fn = pick(['abs', 'floor', 'ceil', 'round', 'max', 'min', 'max', 'min', 'pow', 'sin', 'cos', 'tan', 'atan', 'asin', 'acos', 'log', 'pi', 'e']);
  if (APPROX.has(fn)) approx = true;
  if (fn === 'pi' || fn === 'e') return { t: 'call', fn, args: [] };
  if (fn === 'pow' || fn === 'log') return { t: 'call', fn, args: [gen(d - 1), gen(d - 1)] };
  if (fn === 'max' || fn === 'min') return { t: 'call', fn, args: Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => gen(d - 1)) };
  return { t: 'call', fn, args: [gen(d - 1)] };
}
function atom(d) {
  const r = rnd();
  if (r < 0.5) return { t: 'num', s: pick(LITS) };
  if (r < 0.75) return { t: 'group', x: gen(d) };
  const x = gen(d);
  return x.t === 'call' ? x : { t: 'group', x };
}

const sp = () => (chance(0.35) ? ' ' : '');
const PREC = { '+': 1, '-': 1, '*': 2, '/': 2, '%': 2 };

// ctx: 'free' (top level, argument, right operand), 'addleft' (left operand of + / -), 'mulleft'.
function official(n, ctx) {
  switch (n.t) {
    case 'num': return n.s;
    case 'group': return '(' + sp() + official(n.x, 'free') + sp() + ')';
    case 'call':
      if (n.fn === 'pi' || n.fn === 'e') return n.fn + '(' + sp() + ')';
      return n.fn + '(' + sp() + n.args.map((a) => official(a, 'free')).join(sp() + ',' + sp()) + sp() + ')';
    case 'neg': {
      const inner = official(n.x, 'free');
      return ctx === 'mulleft' ? '(-' + inner + ')' : '-' + sp() + inner;
    }
    case 'bin': {
      const p = PREC[n.op];
      let l = official(n.l, p === 1 ? 'addleft' : 'mulleft');
      let r = official(n.r, 'free');
      if (n.l.t === 'bin' && PREC[n.l.op] < p) l = '(' + official(n.l, 'free') + ')';
      if (n.r.t === 'bin' && PREC[n.r.op] <= p) r = '(' + r + ')';
      return l + sp() + n.op + sp() + r;
    }
  }
}
// Transcendental results go through P(); a second run with a 1e-12 relative nudge drops cases
// whose result depends on the last bits of libm (e.g. huge numbers modulo tan(9)).
let nudge = 1;
const P = (x) => x * nudge;
const FN = { abs: 'Math.abs', floor: 'Math.floor', ceil: 'Math.ceil', round: 'Math.round', max: 'Math.max', min: 'Math.min',
  pow: 'Math.pow', sin: 'Math.sin', cos: 'Math.cos', tan: 'Math.tan', atan: 'Math.atan', asin: 'Math.asin', acos: 'Math.acos' };
function js(n) {
  switch (n.t) {
    case 'num': return n.s;
    case 'group': return '(' + js(n.x) + ')';
    case 'neg': return '(0 - ' + js(n.x) + ')';
    case 'bin': return '(' + js(n.l) + ' ' + n.op + ' ' + js(n.r) + ')';
    case 'call':
      if (n.fn === 'pi') return 'Math.PI';
      if (n.fn === 'e') return 'Math.E';
      if (n.fn === 'log') return 'P(Math.log2(' + js(n.args[1]) + ') / Math.log2(' + js(n.args[0]) + '))';
      const call = FN[n.fn] + '(' + n.args.map(js).join(', ') + ')';
      return APPROX.has(n.fn) ? 'P(' + call + ')' : call;
  }
}

const seen = new Set();
const out = [];
while (out.length < 2000) {
  approx = false;
  const ast = gen(1 + Math.floor(rnd() * 4));
  const expr = official(ast, 'free');
  if (seen.has(expr) || expr.length > 120) continue;
  const src = js(ast);
  nudge = 1;
  const v = eval(src); // eslint-disable-line no-eval -- plain arithmetic generated above
  if (approx) {
    nudge = 1 + 1e-12;
    const w = eval(src); // eslint-disable-line no-eval
    const stable = Number.isNaN(v) ? Number.isNaN(w) : v === w || Math.abs(v - w) <= 1e-6 * Math.max(1, Math.abs(v));
    nudge = 1;
    if (!stable) continue;
  }
  const expected = Number.isNaN(v) ? 'Math error' : String(v);
  seen.add(expr);
  out.push((approx ? 'a' : 'x') + '\t' + expr + '\t' + expected);
}
console.log(out.join('\n'));
