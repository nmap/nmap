# Contributing to Nmap

## Table of Contents

 * [Introduction](#intro)
 * [Code Repository](#repo)
 * [Bug Reports](#bug)
 * [Pull Requests](#pr)
 * [issues.nmap.org redirector](#issues)
 * [Community and licensing](#community)
 * [Ideas for useful contributions](#ideas)
 * [How to make code contributions](#howto)
 * [Style](#style)

## <a name="intro"></a>Introduction

This document is the single entry point for contributing to Nmap. It combines
GitHub-specific workflow notes with the general guidance formerly kept in the
`HACKING` file.

Source is provided because users have a right to know exactly what a program
will do before they run it, and so the community can audit, port, fix, and
extend Nmap. Bug reports are always welcome even when you cannot send a patch.

## <a name="repo"></a>Code Repository

The authoritative code repository is still the Subversion repository at
[https://svn.nmap.org/nmap](https://svn.nmap.org/nmap). The Github repository is
synchronized once per hour. All commits are made directly to Subversion, so
Github is a read-only mirror.

## <a name="bug"></a>Bug Reports

Nmap uses Github Issues to keep track of bug reports. Please be sure to include
the version of Nmap that you are using, steps to reproduce the bug, and a
description of what you expect to be the correct behavior.

## <a name="pr"></a>Pull Requests

Nmap welcomes your code contribution in the form of a Github Pull Request.
Since the Github repository is currently read-only, we cannot merge directly
from the PR. Instead, we will convert your PR into a patch and apply it to the
Subversion repository. We will be sure to properly credit you in the CHANGELOG
file, and the commit message will reference the PR number.

Because not all Nmap committers use Github daily, it is helpful to send a
notification email to [dev@nmap.org](mailto:dev@nmap.org) referencing the PR and
including a short description of the functionality of the patch.

Using pull requests has several advantages over emailed patches:

1. It allows CI build tests to run and check for code issues.

2. Github's interface makes it easy to have a threaded discussion of code
changes.

3. Referencing contributions by PR number is more convenient than tracking by
[seclists.org](http://seclists.org/) mail archive URL, especially when the
discussion spans more than one quarter year.

## <a name="issues"></a>issues.nmap.org redirector

For convenience, you may use [issues.nmap.org](http://issues.nmap.org) to
redirect to issues (bug reports and pull requests) by number (e.g.
[http://issues.nmap.org/34](http://issues.nmap.org/34)) or to link to the
new-issue page: [http://issues.nmap.org/new](http://issues.nmap.org/new).

## <a name="community"></a>Community and licensing

You are highly encouraged to send changes to
[dev@nmap.org](mailto:dev@nmap.org) for possible incorporation into the main
distribution. By sending these changes to Fyodor or one of the Insecure.Org
development mailing lists, it is assumed that you are offering the Nmap Project
(Nmap Software LLC) unlimited, non-exclusive right to reuse, modify, and
relicense the code. This is important because the inability to relicense code
has caused devastating problems for other Free Software projects. Nmap will
always be available Open Source. If you wish to specify special license
conditions of your contributions, just say so when you send them.

Nmap is a community project and has already benefited greatly from outside
contributors (for examples, see the CHANGELOG at
https://nmap.org/changelog.html). Bugfixes and portability changes will almost
always be accepted.

For larger features, send a mail describing your plans to
[dev@nmap.org](mailto:dev@nmap.org) first. List members are often willing to
help. Subscribe with a blank email to
[dev-subscribe@nmap.org](mailto:dev-subscribe@nmap.org). You may also want
[announce-subscribe@nmap.org](mailto:announce-subscribe@nmap.org). Archives are
at http://seclists.org .

## <a name="ideas"></a>Ideas for useful contributions

Of course, you are welcome to work on whatever suits your fancy. Ideas that are
often particularly useful:

* The todo file: `todo/nmap.txt` or https://svn.nmap.org/nmap/todo/nmap.txt
* Bug reports and feature requests at https://github.com/nmap/nmap/issues
* NSE script ideas: https://secwiki.org/w/Nmap_Script_Ideas
* Zenmap GUI improvements

Joining the nmap-dev list
(https://nmap.org/mailman/listinfo/dev) is one of the best ways to help;
requests for assistance and new Nmap-related projects are often posted there.

## <a name="howto"></a>How to make code contributions

Preferred mechanisms:

1. **Github Pull Request** against https://github.com/nmap/nmap (preferred for
   discussion and CI), or
2. Unified diffs against the latest SVN trunk, emailed to
   [dev@nmap.org](mailto:dev@nmap.org).

Get a local copy of the SVN trunk:

```
svn co https://svn.nmap.org/nmap
```

Make your changes, then:

```
svn diff > nmap.patch
```

If you've added several features, send them as several independent patches when
you can.

## <a name="style"></a>Style

Code style guidelines and quality checking tools are documented at
https://secwiki.org/w/Nmap/Code_Standards . The short version is:

* Indent with 2 spaces, not tabs
* No trailing whitespace
* Be consistent
* Use comments
