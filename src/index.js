#!/usr/bin/env node
// Point d'entrée en ligne de commande.
//   node src/index.js collect   --wave 1 [--only V001,V002] [--modules dns,ct,web,network,indexed,threat] [--force] [--strict]
//   node src/index.js score     --wave 1
//   node src/index.js deps      --wave 1
//   node src/index.js compare   --from 1 --to 2
//   node src/index.js aggregate --wave 1
//   node src/index.js disclosure --wave 1
const { runCollect, ALL_MODULES } = require('./collect');
const { runScore } = require('./analysis/scores');
const { runDependencies, runCompare, runAggregate, runDisclosure, runLookalikeExport } = require('./analysis/population');

function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out[k] = true; else { out[k] = next; i++; }
    } else out._.push(a);
  }
  return out;
}

(async () => {
  const a = args(process.argv.slice(2));
  const cmd = a._[0];
  const wave = Number(a.wave || 1);
  switch (cmd) {
    case 'collect':
      await runCollect({
        wave,
        only: a.only ? String(a.only).split(',') : null,
        modules: a.modules ? String(a.modules).split(',') : ALL_MODULES,
        force: !!a.force,
        strict: !!a.strict
      });
      break;
    case 'score': runScore({ wave }); break;
    case 'deps': runDependencies({ wave }); break;
    case 'compare': runCompare({ from: Number(a.from || 1), to: Number(a.to || 2) }); break;
    case 'aggregate': runAggregate({ wave }); break;
    case 'disclosure': runDisclosure({ wave }); break;
    case 'sosies': runLookalikeExport({ wave }); break;
    case 'enrich': await require('./analysis/enrich').runEnrich({ wave }); break;
    default:
      console.log('Commandes : collect | score | sosies | deps | compare | aggregate | disclosure  (voir README.md)');
      process.exitCode = 1;
  }
})().catch((e) => { console.error(e); process.exit(1); });
