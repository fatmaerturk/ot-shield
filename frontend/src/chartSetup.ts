// Dark-theme defaults for every Chart.js chart. Charts paint to a <canvas> the
// global dark-theme CSS can't reach, so a chart that doesn't set its own tick/
// legend colour would otherwise draw Chart.js's light-theme near-black (#666)
// labels on the near-black surface. Pages that set explicit colours still win;
// this only fixes the ones relying on the default. Mirrors the --ots-text ramp.
//
// This lived in index.tsx, which forced chart.js (~200kB raw) into the MAIN
// bundle - so even chart-less pages (e.g. the Login first paint) downloaded it.
// It's now a side-effect module imported by each chart-rendering component, so
// chart.js stays in the (lazy) route chunks that actually draw charts. chart.js
// is a single shared module across chunks, so whichever chart chunk loads first
// applies these defaults globally; later imports re-apply the identical values
// (idempotent), and module evaluation runs before the component renders.
import { Chart as ChartJS } from 'chart.js';

ChartJS.defaults.color = '#C9BEDC';                    // ticks, legend, titles
ChartJS.defaults.borderColor = 'rgba(201,190,220,0.12)'; // grid + axis lines

export {};
