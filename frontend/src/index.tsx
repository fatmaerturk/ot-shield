import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import App from './App';
import reportWebVitals from './reportWebVitals';
import { Chart as ChartJS } from 'chart.js';

// Dark-theme defaults for every Chart.js chart. Charts paint to a <canvas> the
// global dark-theme CSS can't reach, so a chart that doesn't set its own tick/
// legend colour would otherwise draw Chart.js's light-theme near-black (#666)
// labels on the near-black surface. Pages that set explicit colours still win;
// this only fixes the ones relying on the default. Mirrors the --ots-text ramp.
ChartJS.defaults.color = '#C9BEDC';                    // ticks, legend, titles
ChartJS.defaults.borderColor = 'rgba(201,190,220,0.12)'; // grid + axis lines

const root = ReactDOM.createRoot(
  document.getElementById('root') as HTMLElement
);
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

// If you want to start measuring performance in your app, pass a function
// to log results (for example: reportWebVitals(console.log))
// or send to an analytics endpoint. Learn more: https://bit.ly/CRA-vitals
reportWebVitals();
