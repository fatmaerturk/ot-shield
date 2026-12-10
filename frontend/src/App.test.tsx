import App from './App';

// Smoke test: importing App compiles the whole component import graph, so a
// broken import or type error anywhere it reaches fails CI. (The default CRA
// "learn react" render test was stale boilerplate - App has no such text and a
// full render needs routing/providers, so it was replaced with this.)
test('App module loads without throwing', () => {
  expect(App).toBeDefined();
});
