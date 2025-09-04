#!/usr/bin/env python3
import sys
import json
import csv
from pathlib import Path

AUTHOR = 't.me/Bengamin_Button t.me/XillenAdapter'

def usage():
	print(AUTHOR)
	print('usage: python main.py <report.json> [--out summary.json] [--csv summary.csv]')


def normalize_iter(value):
	if value is None:
		return []
	if isinstance(value, list):
		return value
	return [value]


def extract_iocs(rep: dict) -> dict:
	urls = set()
	domains = set()
	ips = set()
	hashes = set()
	for k in ('network', 'artifacts', 'indicators', 'iocs'):
		for item in normalize_iter(rep.get(k)):
			if not isinstance(item, (dict,)):
				continue
			for v in item.values():
				if isinstance(v, str):
					lv = v.lower()
					if lv.startswith('http://') or lv.startswith('https://'):
						urls.add(v)
					elif lv.count('.') >= 1 and all(p.isalnum() or p in '-_' for p in lv.replace('.', '')):
						domains.add(v)
					if len(lv) in (32, 40, 64) and all(c in '0123456789abcdef' for c in lv):
						hashes.add(v)
			elif isinstance(v, dict):
				for kk, vv in v.items():
					if kk in ('url', 'domain') and isinstance(vv, str):
						(urls if kk == 'url' else domains).add(vv)
	return {
		'urls': sorted(urls),
		'domains': sorted(domains),
		'ips': sorted(ips),
		'hashes': sorted(hashes),
	}


def extract_processes(rep: dict) -> list:
	procs = []
	for k in ('processes', 'behavior', 'process_tree'):
		items = rep.get(k)
		if isinstance(items, list):
			for p in items:
				if isinstance(p, dict):
					name = p.get('name') or p.get('image') or p.get('process')
					cmd = p.get('cmdline') or p.get('command_line') or p.get('cmd')
					pid = p.get('pid')
					if name or cmd or pid:
						procs.append({'name': name, 'cmdline': cmd, 'pid': pid})
	return procs


def summarize(rep: dict) -> dict:
	return {
		'authors': AUTHOR,
		'family': rep.get('family') or rep.get('malware_family') or 'unknown',
		'score': rep.get('score') or rep.get('threat_score') or 0,
		'iocs': extract_iocs(rep),
		'processes': extract_processes(rep)[:100],
	}


def write_json(obj, path):
	Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding='utf-8')


def write_csv(summary: dict, path):
	with open(path, 'w', newline='', encoding='utf-8') as f:
		w = csv.writer(f)
		w.writerow(['type', 'value'])
		for t in ('urls', 'domains', 'ips', 'hashes'):
			for v in summary['iocs'][t]:
				w.writerow([t, v])


def main():
	print(AUTHOR)
	if len(sys.argv) < 2:
		usage(); sys.exit(1)
	report_path = sys.argv[1]
	out_json = 'summary.json'
	out_csv = None
	for i in range(2, len(sys.argv)):
		if sys.argv[i] == '--out' and i + 1 < len(sys.argv):
			out_json = sys.argv[i+1]
		elif sys.argv[i] == '--csv' and i + 1 < len(sys.argv):
			out_csv = sys.argv[i+1]
	try:
		data = json.loads(Path(report_path).read_text(encoding='utf-8'))
	except Exception as e:
		print('failed to read report:', e); sys.exit(2)
	summary = summarize(data)
	write_json(summary, out_json)
	if out_csv:
		write_csv(summary, out_csv)
	print(out_json)
	if out_csv:
		print(out_csv)

if __name__ == '__main__':
	main()
