import os
from PyInstaller.utils.hooks import collect_data_files,collect_submodules
single=os.environ.get('AWSIR_ONEFILE')=='1'
a=Analysis(['launcher.py'],pathex=['src'],datas=[('src/awsir/*.yaml','awsir')]+collect_data_files('botocore')+collect_data_files('boto3'),hiddenimports=collect_submodules('ijson.backends')+['sqlite3'],excludes=['pytest','ruff'])
pyz=PYZ(a.pure)
exe=EXE(pyz,a.scripts,*([a.binaries,a.datas] if single else []),exclude_binaries=not single,name='awsir',console=True,upx=False)
if not single:
    folder=COLLECT(exe,a.binaries,a.datas,name='awsir',upx=False)
