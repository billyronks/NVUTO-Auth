import argparse, json, os, pathlib, re, subprocess, sys

ap = argparse.ArgumentParser()
ap.add_argument('--no-mutate', action='store_true', help='Verify formatting and contracts without mutating tracked files (default behavior)')
ap.parse_args()

root = pathlib.Path(__file__).resolve().parents[1]
exe_suffix = '.exe' if os.name == 'nt' else ''
env = os.environ.copy()
env.setdefault('GOMAXPROCS', '2')
env.setdefault('GOFLAGS', '-p=2')
env['GOCACHE'] = str(root / '.cache/go-build')
env['GOMODCACHE'] = str(root / '.cache/go-mod')

subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts', '-p', 'test_*.py'], cwd=root, check=True)

gofmt_targets = ['main.go', 'cmd', 'internal', 'examples', 'deploy/caddy', 'tests', 'sdk', 'tools']
print('Running: gofmt -l', ' '.join(gofmt_targets), flush=True)
unformatted = subprocess.check_output(['gofmt', '-l', *gofmt_targets], cwd=root, env=env, text=True).strip()
if unformatted:
    raise SystemExit('Unformatted Go files:\n' + unformatted)

for args in [
    ['go', 'test', '-p', '2', './...'],
    ['go', 'vet', './...'],
    ['go', 'build', '-o', '.cache/nvuto-auth' + exe_suffix, '.'],
]:
    print('Running:', ' '.join(args), flush=True)
    result = subprocess.run(args, cwd=root, env=env)
    if result.returncode:
        sys.exit(result.returncode)

contract = json.loads((root / 'openapi.json').read_text(encoding='utf-8'))
source = (root / 'internal/service/service.go').read_text(encoding='utf-8')
actual = set(re.findall(r'"(GET|POST|DELETE|PUT|PATCH) (/api/v1/auth[^"]+)"', source))
documented = {(method.upper(), path) for path, operations in contract['paths'].items() if path.startswith('/api/v1/auth') for method in operations}
if actual != documented:
    raise SystemExit('API contract mismatch: ' + str(actual ^ documented))
print('API route contract matches:', len(actual), 'operations')

for method, path in documented:
    operation = contract['paths'][path][method.lower()]
    if 'requestBody' in operation:
        expected = set(operation['requestBody']['content']['application/json']['schema']['properties'])
        pattern = method + ' ' + path
        match = re.search(re.escape('"' + pattern + '"') + r'\s*:\s*"([^"]*)"', source)
        if not match or set(match.group(1).split()) != expected:
            raise SystemExit('Request schema mismatch: ' + pattern)
print('API request field contracts match')

result = subprocess.run([sys.executable, str(root / 'scripts/verify_prd_matrix.py'), '--strict'], cwd=root)
if result.returncode:
    sys.exit(result.returncode)
