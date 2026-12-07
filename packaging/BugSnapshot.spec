# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置。

在 packaging 目录的上级（项目根目录）执行：
    pyinstaller packaging/BugSnapshot.spec --noconfirm
"""

block_cipher = None

a = Analysis(
    ['../main.py'],
    pathex=['..'],
    binaries=[],
    datas=[],
    hiddenimports=[
        'analysis.rule_engine',
        'app.gui',
        'app.repair_window',
        'collector.event_collector',
        'collector.log_importer',
        'collector.system_info',
        'export.zip_exporter',
        'repair.executor',
        'repair.planner',
        'repair.service_inspector',
        'report.generator',
        'storage.database',
        'storage.paths',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['pytest', 'unittest', 'tkinter.test'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='BugSnapshot',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,          # 图形界面程序，不显示控制台
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='BugSnapshot',
)
