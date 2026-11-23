# Introduction

[![PythonCodeAudit Badge](https://img.shields.io/badge/Python%20Code%20Audit-Security%20Verified-FF0000?style=flat-square)](https://github.com/nocomplexity/codeaudit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/10970/badge)](https://www.bestpractices.dev/projects/10970) 
[![PyPI - Version](https://img.shields.io/pypi/v/codeaudit.svg)](https://pypi.org/project/codeaudit)
[![Documentation](https://img.shields.io/badge/Python%20Code%20Audit%20Handbook-Available-blue)](https://nocomplexity.com/documents/codeaudit/intro.html)
[![License](https://img.shields.io/badge/License-GPLv3-FFD700)](https://nocomplexity.com/documents/codeaudit/license.html)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24402976.svg)](https://doi.org/10.5281/zenodo.24402976)
[![Try WebAssembly Version](https://img.shields.io/badge/Try_Live-In%20Your%20Browser-8A2BE2)](https://nocomplexity.com/codeauditapp/dashboardapp.html)


![CodeauditLogo](images/codeauditlogo.png)

**Python Code Audit** is a Static Application **Security** Testing (SAST) tool used to find **security weaknesses** in Python code.

::::{grid} 
:gutter: 3 

:::{grid-item-card}
{octicon}`rocket;4em;caption-text` **Launch Web version**

Audit Python packages instantly. No install required. Perfect for scanning PyPI packages before you use them. Runs entirely in your browser. Zero data sent to servers. No analytics. No telemetry. Ever.

+++

```{button-link} https://nocomplexity.com/codeauditapp/dashboardapp.html
:color: danger
:align: center
Launch 
```
:::
::::

::::{grid} 2
:class-container: text-center
:gutter: 3

:::{grid-item-card}
{octicon}`light-bulb;4em;caption-text` **Getting Started**
^^^
In the Getting Started section you can find installation instructions and a high-level overview of the main concepts.
+++
```{button-ref} installation
:color: danger
Quick Start Guide
```
:::

:::{grid-item-card}
{octicon}`book;4em;caption-text` **User Guide**
^^^
Check out the User Guides for in-depth information on the key concepts of Python Code Audit.
+++
```{button-ref} userguide
:color: danger
User Guide
```
:::

::::
%end grid

::::{grid} 2
:class-container: text-center
:gutter: 3

:::{grid-item-card}
{octicon}`package-dependencies;4em;caption-text` **API Reference**
^^^
The API reference guide contains detailed information on all methods to create your own dashboards or extra functionality for your specific needs.

+++
```{button-ref} apidocs/modules
:color: danger
API Reference
```
:::

:::{grid-item-card}
{octicon}`person-add;4em;caption-text` **Contributor's Guide**
^^^
Want to improve the documentation? Missing a security validation? Found a bug? Improve existing functionalities?
The contributing guidelines will guide you!

+++
```{button-ref} CONTRIBUTE
:color: danger
Contribute and Join the team!
```
:::

::::
%end grid


:::{admonition} Python programs are not immune to cybersecurity threats.
:class: danger
Validating Python code for **security weaknesses** is essential, whether you are writing your own programs or relying on third-party applications.
:::



**Python Code Audit** offers a powerful yet straightforward security solution:

* **Ease of Use**: Simple to operate for quick audits.

* **Extensibility**: Easy to customize and adapt for diverse use cases.

* **Impactful Analysis**: Powerful detection of security weaknesses that have the potential to become critical vulnerabilities.

Enjoying **Python Code Audit**? Support us with a [GitHub star](https://github.com/nocomplexity/codeaudit)! It’s a simple way to help others find us and contributes to a more secure Python ecosystem. ⭐️



## Features

:::{admonition} Python Code Audit has the following features:
:class: tip


* **Vulnerability Detection**: Identifies potential security issues in Python files. Crucial to check trust in Python modules and essential for security research.

+++

* **Complexity & Statistics**: Reports security-relevant complexity statistics using a fast, lightweight [cyclomatic complexity](https://en.wikipedia.org/wiki/Cyclomatic_complexity) count by using Python (Abstract Syntax Tree) AST capabilities.

+++


* **External Egress Detection**: Identifies embedded API keys and logic that enables communication with remote services, helping uncover hidden data exfiltration paths.

+++

* **Module Usage & External Vulnerabilities**: Detects used modules and reports known vulnerabilities in used modules.


+++
* **Inline Issue Reporting**: Shows potential security issues with line numbers and crucial code snippets. 


+++
* **HTML Reports**: All output is saved in simple, static HTML reports. Viewable in any browser.

:::



## Background

The availability of well-maintained, open source SAST tools for Python is limited. While Bandit is a known tool, its usefulness is significantly limited. It struggles to identify a broad range of security weaknesses and fails to perform many crucial Python security validations based on modules from the Python Standard Library. Additionally, its Command Line Interface (CLI) can present a steep learning curve for non-technical users. 
To keep up with current threats, you need a Python Application Security Testing tool that evolves to deliver deeper insights and [high accuracy](https://nocomplexity.com/stop-using-bandit/).




:::{note}
This `Python Code Audit` tool is built to be fast, lightweight, and easy to use.

By default, the tool scans Python code against more than **95 rules** to detect potential security vulnerabilities. These rules target unsafe constructs of the standard Python libraries that could pose a security risk. 

:::

:::{admonition} Donate
:class: hint
Our mission is to make cybersecurity simpler and more robust. Join us in building a better open-source solution—your support makes it possible. All donations will be used strictly to fund the development and maintenance of Python Code Audit.

```{button-link} https://buy.stripe.com/5kQ6oH3dm4RO1ujaOUgbm02
:color: danger
Make A Donation
```
If you are unable to make a small donation, that’s fine. Just enjoy this tool and [spread the word](share-label)!
:::
