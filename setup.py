from setuptools import setup

from utils.version import __version__

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

with open("requirements.txt", encoding="utf-8") as f:
    requirements = [line.strip() for line in f if line.strip()]

setup(
    name="nbutools",
    version=__version__,
    description="Utils for auditing a NetBackup infrastructure written in python",
    long_description=long_description,
    long_description_content_type="text/markdown",
    author="AirbusSeclab",
    python_requires=">=3.11",
    packages=["utils", "GetConfigInfos", "PreAuthCartography", "ListUsersInfoFromDB"],
    entry_points={
        "console_scripts": [
            "nbuscan=GetConfigInfos.main:main",
            "nbumap=PreAuthCartography.main:main",
            "nbudbdump=ListUsersInfoFromDB.main:main",
        ]
    },
    install_requires=requirements,
)
