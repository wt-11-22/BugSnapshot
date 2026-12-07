"""诊断包 ZIP 导出。"""

import json
from pathlib import Path
import zipfile


PACKAGE_README = (
    "BugSnapshot diagnostic package\n"
    "Review all files for passwords, tokens, personal information and "
    "private paths before sharing.\n"
    "Events close in time to a fault are not necessarily its cause.\n"
)


def create_diagnostic_zip(session, html_path, zip_path):
    """把 HTML 报告和结构化诊断数据打包成 ZIP。

    参数校验：拒绝非字典的 session 和缺失的 HTML 报告，避免生成
    一个内容不完整、事后才发现无法打开的诊断包。
    """
    if not isinstance(session, dict):
        raise TypeError("session 必须是字典类型。")

    html_path = Path(html_path)
    zip_path = Path(zip_path)

    if not html_path.is_file():
        raise FileNotFoundError(
            "HTML 报告不存在，无法生成诊断包：{}".format(html_path)
        )

    zip_path.parent.mkdir(parents=True, exist_ok=True)

    # 深拷贝语义：复制顶层字典，避免打包过程中被其他线程修改。
    payload = dict(session)

    with zipfile.ZipFile(str(zip_path), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(str(html_path), arcname="report.html")
        archive.writestr(
            "diagnostic.json",
            json.dumps(payload, ensure_ascii=False, indent=2),
        )
        archive.writestr("README.txt", PACKAGE_README)

    return zip_path
