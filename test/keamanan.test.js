// Security test: header keamanan, batasan body, body JSON invalid
const { createApp } = require('../src/app');
const { createRepo } = require('../src/repo');
const { createKrsService } = require('../src/krsService');

describe('Keamanan API', () => {
  let server, base, postRaw;

  beforeAll((done) => {
    server = createApp(createKrsService(createRepo())).listen(0, () => {
      base = `http://localhost:${server.address().port}`;
      // Helper: POST dengan raw body string (bukan JSON object)
      postRaw = (bodyStr) =>
        fetch(`${base}/krs`, { method: 'POST', body: bodyStr });
      done();
    });
  });

  afterAll((done) => {
    server.closeAllConnections();
    server.close(done);
  });

  test('X-Content-Type-Options: nosniff', async () => {
    const res = await fetch(`${base}/health`);
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });

  test('X-Frame-Options: DENY', async () => {
    const res = await fetch(`${base}/health`);
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
  });

  test('Content-Security-Policy: default-src self', async () => {
    const res = await fetch(`${base}/health`);
    expect(res.headers.get('Content-Security-Policy')).toContain("default-src 'self'");
  });

  test('Body melebihi 100 KB menjawab 413', async () => {
    const besar = '{ "nim": "221011400001", "kodeMk": "' + 'X'.repeat(101 * 1024) + '" }';
    const res = await postRaw(besar);
    expect(res.status).toBe(413);
  });

  test('Body bukan JSON menjawab 400', async () => {
    const res = await postRaw('ini bukan json!');
    expect(res.status).toBe(400);
  });
});
