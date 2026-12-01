"""Exercise the actual Tk widgets and handlers, including async loading."""
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch
from app import HistoryApp
from demo import create_demo


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=create_demo(Path(self.temp.name)/'History')
        self.root=tk.Tk();self.root.withdraw()
        self.app=HistoryApp(self.root)
        self.app.load_path(self.path)
        deadline=time.monotonic()+5
        while self.app.busy and time.monotonic()<deadline:
            self.root.update();time.sleep(0.01)
        self.assertIsNotNone(self.app.evidence)

    def tearDown(self):
        for child in self.root.winfo_children():
            if isinstance(child,tk.Toplevel):child.destroy()
        self.root.destroy();self.temp.cleanup()

    def test_async_load_filter_and_reset(self):
        self.assertEqual(len(self.app.tree.get_children()),8)
        self.app.keyword.set('SQLite');self.app.end.set('2026-12-01');self.app.apply_filters()
        self.assertEqual(len(self.app.tree.get_children()),4)
        self.app.reset_filters()
        self.assertEqual(len(self.app.tree.get_children()),8)

    def test_invalid_filter_keeps_previous_results(self):
        self.app.start.set('2026-02-30')
        with patch('app.messagebox.showerror') as error:
            self.app.apply_filters();error.assert_called_once()
        self.assertEqual(len(self.app.visible),8)

    def test_export_button_handler(self):
        target=Path(self.temp.name)/'output.csv'
        with patch('app.filedialog.asksaveasfilename',return_value=str(target)), patch('app.messagebox.showinfo') as notice:
            self.app.choose_export();notice.assert_called_once()
        self.assertTrue(target.exists())
        self.assertTrue(target.with_name(target.name+'.audit.json').exists())

    def test_detail_dialog(self):
        self.app.tree.selection_set('0');self.app.show_details()
        dialogs=[w for w in self.root.winfo_children() if isinstance(w,tk.Toplevel)]
        self.assertEqual(len(dialogs),1)
        widget=next(w for w in dialogs[0].winfo_children() if isinstance(w,tk.Text))
        self.assertIn('https://www.python.org/',widget.get('1.0','end'))

if __name__=='__main__':unittest.main(verbosity=2)
