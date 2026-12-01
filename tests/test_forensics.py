from contextlib import closing
import csv
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from demo import create_demo
from forensics import convert_time, export_csv, filter_visits, load_history, sha256, statistics


class ForensicsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.path=create_demo(self.root/'History')
        self.evidence=load_history(self.path)

    def tearDown(self):self.temp.cleanup()

    def test_load_and_readonly_hash(self):
        self.assertEqual(len(self.evidence.visits),8)
        self.assertEqual(self.evidence.digest,sha256(self.path))
        self.assertEqual(self.evidence.visits[0].time,'2026-12-01 09:00:00')

    def test_dates_inclusive(self):
        self.assertEqual(len(filter_visits(self.evidence.visits,start='2026-12-01',end='2026-12-01')),7)
        self.assertEqual(len(filter_visits(self.evidence.visits,start='2026-12-02')),1)

    def test_keyword_and_combined_filter(self):
        self.assertEqual(len(filter_visits(self.evidence.visits,'SQLITE')),5)
        self.assertEqual(len(filter_visits(self.evidence.visits,'sqlite',end='2026-12-01')),4)
        self.assertEqual(len(filter_visits(self.evidence.visits,"' OR 1=1 --")),0)

    def test_invalid_dates(self):
        for start,end in [('2026-12-02','2026-12-01'),('2026-02-30',''),('2026-1-1','')]:
            with self.assertRaises(ValueError):filter_visits(self.evidence.visits,start=start,end=end)

    def test_domain_statistics_and_repeated_url(self):
        self.assertEqual(statistics(self.evidence.visits)['domains'],5)
        self.assertEqual(sum(v.url=='https://www.sqlite.org/docs.html' for v in self.evidence.visits),2)
        self.assertEqual(statistics([])['count'],0)

    def test_limit_is_explicit(self):
        small=load_history(self.path,limit=3)
        self.assertTrue(small.truncated)
        self.assertEqual(small.total,8)

    def test_corrupt_and_wrong_schema(self):
        bad=self.root/'bad';bad.write_bytes(b'not sqlite')
        with self.assertRaises(ValueError):load_history(bad)
        wrong=self.root/'wrong.sqlite'
        with closing(sqlite3.connect(wrong)) as conn, conn:conn.execute('CREATE TABLE other(a)')
        with self.assertRaises(ValueError):load_history(wrong)

    def test_active_wal_rejected(self):
        self.path.with_name('History-wal').write_bytes(b'pending')
        with self.assertRaises(ValueError):load_history(self.path)

    def test_empty_database(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute('DELETE FROM visits');conn.execute('DELETE FROM urls')
        self.assertEqual(load_history(self.path).total,0)

    def test_abnormal_timestamp(self):
        self.assertEqual(convert_time(0),'')
        self.assertEqual(convert_time(2**63-1),'')
        self.assertEqual(convert_time(None),'')

    def test_export_audit_and_row_count(self):
        target=self.root/'result.csv'
        rows=filter_visits(self.evidence.visits,'sqlite')
        audit=export_csv(self.evidence,rows,target,{'keyword':'sqlite'})
        with target.open(encoding='utf-8-sig',newline='') as stream:output=list(csv.reader(stream))
        self.assertEqual(len(output),6)
        self.assertEqual(audit['exported_visits'],5)
        self.assertEqual(audit['csv_sha256'],sha256(target))
        self.assertEqual(audit['source_sha256'],sha256(self.path))
        saved=json.loads(target.with_name(target.name+'.audit.json').read_text(encoding='utf-8'))
        self.assertEqual(saved['timezone'],'UTC+08:00')

    def test_export_cannot_overwrite_evidence(self):
        for output in [self.path,self.path.with_name('History-wal')]:
            with self.assertRaises(ValueError):export_csv(self.evidence,self.evidence.visits,output)
        self.assertEqual(sha256(self.path),self.evidence.digest)

    def test_hardlink_cannot_overwrite_evidence(self):
        link=self.root/'alias.csv'
        os.link(self.path,link)
        with self.assertRaises(ValueError):export_csv(self.evidence,self.evidence.visits,link)

    def test_source_change_blocks_export(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:conn.execute("UPDATE urls SET title='changed' WHERE id=1")
        with self.assertRaises(ValueError):export_csv(self.evidence,self.evidence.visits,self.root/'changed.csv')

    def test_formula_protection(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:conn.execute("UPDATE urls SET title='=1+1' WHERE id=1")
        evidence=load_history(self.path)
        target=self.root/'safe.csv';export_csv(evidence,evidence.visits,target)
        with target.open(encoding='utf-8-sig',newline='') as stream:rows=list(csv.reader(stream))
        self.assertEqual(rows[1][2],"'=1+1")
        self.assertEqual(evidence.visits[0].title,'=1+1')

if __name__=='__main__':unittest.main(verbosity=2)
