"""HistoryLens - local browser history forensics desktop application."""
import argparse
import queue
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

from demo import create_demo
from forensics import load_history, filter_visits, statistics, export_csv


class HistoryApp:
    def __init__(self, root):
        self.root=root
        root.title('HistoryLens · 浏览器历史取证分析')
        root.geometry('1260x790'); root.minsize(1050,680)
        root.configure(bg='#f2f5f8')
        self.evidence=None; self.visible=[]; self.messages=queue.Queue(); self.busy=False
        self.keyword=tk.StringVar();self.start=tk.StringVar();self.end=tk.StringVar()
        self.source=tk.StringVar(value='请选择关闭浏览器后保存的 History 数据库副本')
        self.overview=tk.StringVar(value='尚未载入数据')
        self.hash_text=tk.StringVar(value='SHA-256  —')
        self.status=tk.StringVar(value='本地分析 · 只读打开 · 北京时间 UTC+8')
        self.domain_text=tk.StringVar(value='载入后显示域名访问统计')
        style=ttk.Style();style.theme_use('clam')
        style.configure('TFrame',background='#f2f5f8')
        style.configure('TLabel',background='#f2f5f8',font=('Microsoft YaHei UI',10))
        style.configure('TButton',font=('Microsoft YaHei UI',10),padding=(12,7))
        style.configure('Accent.TButton',background='#174b65',foreground='white')
        style.configure('Treeview',font=('Microsoft YaHei UI',9),rowheight=29,background='white',fieldbackground='white')
        style.configure('Treeview.Heading',font=('Microsoft YaHei UI',9,'bold'),padding=7)
        header=tk.Frame(root,bg='#16394c',padx=24,pady=18);header.pack(fill='x')
        tk.Label(header,text='HistoryLens',bg='#16394c',fg='white',font=('Segoe UI',23,'bold')).pack(side='left')
        tk.Label(header,text='浏览器历史取证分析',bg='#16394c',fg='#c3dce8',font=('Microsoft YaHei UI',12)).pack(side='left',padx=22)
        self.open_button=ttk.Button(header,text='打开数据库',command=self.choose_file,style='Accent.TButton');self.open_button.pack(side='right')
        self.demo_button=ttk.Button(header,text='载入演示数据',command=self.load_demo);self.demo_button.pack(side='right',padx=10)
        body=ttk.Frame(root,padding=(22,16));body.pack(fill='both',expand=True)
        ttk.Label(body,textvariable=self.source,wraplength=1200).pack(anchor='w')
        ttk.Label(body,textvariable=self.hash_text,font=('Consolas',9),foreground='#526b79').pack(anchor='w',pady=(7,12))
        ttk.Label(body,textvariable=self.overview,font=('Microsoft YaHei UI',12,'bold'),foreground='#174b65').pack(anchor='w')
        controls=ttk.Frame(body);controls.pack(fill='x',pady=(16,12))
        ttk.Label(controls,text='关键词').pack(side='left')
        self.keyword_entry=ttk.Entry(controls,textvariable=self.keyword,width=25);self.keyword_entry.pack(side='left',padx=(8,16))
        ttk.Label(controls,text='开始日期').pack(side='left')
        ttk.Entry(controls,textvariable=self.start,width=13).pack(side='left',padx=8)
        ttk.Label(controls,text='结束日期').pack(side='left')
        ttk.Entry(controls,textvariable=self.end,width=13).pack(side='left',padx=8)
        ttk.Button(controls,text='筛选',command=self.apply_filters).pack(side='left',padx=4)
        ttk.Button(controls,text='重置',command=self.reset_filters).pack(side='left',padx=4)
        self.export_button=ttk.Button(controls,text='导出 CSV',command=self.choose_export,state='disabled');self.export_button.pack(side='right')
        ttk.Label(body,text='日期格式 YYYY-MM-DD；关键词匹配标题、网址与域名。双击记录可查看完整字段。',foreground='#607584',font=('Microsoft YaHei UI',9)).pack(anchor='w',pady=(0,9))
        grid=ttk.Frame(body);grid.pack(fill='both',expand=True)
        columns=('id','time','title','domain','url')
        self.tree=ttk.Treeview(grid,columns=columns,show='headings',selectmode='browse')
        for col,label,width in [('id','编号',48),('time','北京时间 UTC+8',162),('title','网页标题',230),('domain','域名',190),('url','完整网址',450)]:
            self.tree.heading(col,text=label);self.tree.column(col,width=width,minwidth=45,stretch=col in ['title','url'])
        self.tree.tag_configure('odd',background='#f0f5f8')
        y=ttk.Scrollbar(grid,orient='vertical',command=self.tree.yview);x=ttk.Scrollbar(grid,orient='horizontal',command=self.tree.xview)
        self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
        self.tree.grid(row=0,column=0,sticky='nsew');y.grid(row=0,column=1,sticky='ns');x.grid(row=1,column=0,sticky='ew')
        grid.rowconfigure(0,weight=1);grid.columnconfigure(0,weight=1)
        ttk.Label(body,textvariable=self.domain_text,foreground='#526b79',wraplength=1190).pack(anchor='w',pady=10)
        ttk.Label(body,textvariable=self.status,foreground='#526b79',font=('Microsoft YaHei UI',9)).pack(anchor='w')
        self.tree.bind('<Double-1>',self.show_details);self.keyword_entry.bind('<Return>',lambda event:self.apply_filters())
        root.after(80,self.poll)

    def choose_file(self):
        path=filedialog.askopenfilename(title='选择 History 数据库副本',filetypes=[('所有文件','*')])
        if path:self.load_path(path)

    def load_demo(self):
        path=Path(tempfile.mkdtemp(prefix='historylens_demo_'))/'demo_History.sqlite'
        create_demo(path);self.load_path(path,demo=True)

    def load_path(self,path,demo=False):
        if self.busy:return
        self.busy=True;self.open_button.configure(state='disabled');self.demo_button.configure(state='disabled');self.export_button.configure(state='disabled')
        self.status.set('正在检查并读取数据库…')
        def worker():
            try:self.messages.put(('success',load_history(path),demo))
            except Exception as exc:self.messages.put(('error',str(exc),False))
        threading.Thread(target=worker,daemon=True).start()

    def poll(self):
        try:
            while True:
                kind,value,demo=self.messages.get_nowait()
                self.busy=False;self.open_button.configure(state='normal');self.demo_button.configure(state='normal')
                if kind=='success':
                    self.evidence=value
                    self.source.set(('演示数据（程序生成） · ' if demo else '证据副本 · ')+value.path.name+f'  ·  {value.size:,} 字节')
                    self.hash_text.set('SHA-256  '+value.digest)
                    self.keyword.set('');self.start.set('');self.end.set('');self.apply_filters()
                else:
                    self.status.set('导入失败：'+value)
                    messagebox.showerror('导入失败',value)
                    if self.evidence:self.export_button.configure(state='normal')
        except queue.Empty:pass
        self.root.after(80,self.poll)

    def apply_filters(self):
        if not self.evidence or self.busy:return
        try:rows=filter_visits(self.evidence.visits,self.keyword.get(),self.start.get(),self.end.get())
        except ValueError as exc:
            messagebox.showerror('筛选条件有误',str(exc));return
        self.visible=rows
        self.applied_filters={'keyword':self.keyword.get(),'start':self.start.get(),'end':self.end.get()}
        self.tree.delete(*self.tree.get_children())
        for i,row in enumerate(rows):
            self.tree.insert('','end',iid=str(i),values=(row.visit_id,row.time or '时间异常',row.title,row.domain,row.url),tags=('odd',) if i%2 else ())
        stats=statistics(rows)
        self.overview.set(f'当前 {stats["count"]} 条访问  /  {stats["domains"]} 个域名    数据库共 {self.evidence.total} 条')
        self.domain_text.set('域名统计：'+('   ·   '.join(f'{host}  {count} 次' for host,count in stats['top_domains']) or '无匹配记录'))
        notice=f'时间范围：{stats["first"] or "—"}  至  {stats["last"] or "—"}   |   UTC+8'
        if self.evidence.truncated:notice+=f'   |   仅载入前 {len(self.evidence.visits)} 条，导出基于已载入数据'
        if stats['invalid_times']:notice+=f'   |   时间异常 {stats["invalid_times"]} 条'
        self.status.set(notice);self.export_button.configure(state='normal')

    def reset_filters(self):
        self.keyword.set('');self.start.set('');self.end.set('');self.apply_filters()

    def choose_export(self):
        if not self.evidence:return
        path=filedialog.asksaveasfilename(title='导出当前筛选结果',defaultextension='.csv',filetypes=[('CSV 文件','*.csv')])
        if not path:return
        audit=Path(path).with_name(Path(path).name+'.audit.json')
        if audit.exists() and not messagebox.askyesno('覆盖核验记录',f'核验记录已存在，是否覆盖？\n{audit}'):
            return
        try:
            export_csv(self.evidence,self.visible,path,self.applied_filters)
            self.status.set(f'已导出 {len(self.visible)} 条记录及哈希核验 JSON：{path}')
            messagebox.showinfo('导出完成',f'已导出 {len(self.visible)} 条访问记录。\n同时生成 .audit.json 核验文件。')
        except (OSError,ValueError) as exc:messagebox.showerror('导出失败',str(exc))

    def show_details(self,event=None):
        selected=self.tree.selection()
        if not selected:return
        row=self.visible[int(selected[0])]
        dialog=tk.Toplevel(self.root);dialog.title('访问记录详情');dialog.geometry('820x350')
        text=tk.Text(dialog,wrap='word',font=('Microsoft YaHei UI',11),padx=16,pady=16)
        text.pack(fill='both',expand=True)
        text.insert('1.0',f'访问编号：{row.visit_id}\n北京时间：{row.time or "时间异常"}\n标题：{row.title}\n域名：{row.domain}\n网址：{row.url}\n来源访问编号：{row.from_visit}\n原始时间戳：{row.raw_time}')
        text.configure(state='disabled')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('history',nargs='?',help='History 数据库副本路径')
    parser.add_argument('--demo',action='store_true',help='生成并载入演示数据')
    args=parser.parse_args()
    root=tk.Tk();app=HistoryApp(root)
    if args.demo:root.after(120,app.load_demo)
    elif args.history:root.after(120,lambda:app.load_path(args.history))
    root.mainloop()

if __name__=='__main__':main()
