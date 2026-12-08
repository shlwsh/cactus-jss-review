\NeedsTeXFormat{LaTeX2e}
\ProvidesClass{style/emse-article}[2026/12/03 Clean Springer EMSE editable LaTeX manuscript class]
\DeclareOption*{\PassOptionsToClass{\CurrentOption}{article}}
\ProcessOptions\relax
\LoadClass[11pt]{article}
\RequirePackage[margin=1in]{geometry}
\RequirePackage[round,authoryear,sort]{natbib}
\RequirePackage{authblk}
\renewcommand\Authfont{\normalsize}
\renewcommand\Affilfont{\small\itshape}
\setlength{\affilsep}{0.4em}
\newcommand{\emsekeywords}[1]{\par\noindent\textbf{Keywords:} #1\par}
% Breakable code identifier macro: breaks cleanly at underscores and slashes without swallowing spaces
\DeclareRobustCommand{\codeid}[1]{{\ttfamily\begingroup\endlinechar=-1\lccode`\~=`\_\lowercase{\def~{\_\allowbreak}}\lccode`\~=`\/\lowercase{\def~{/\allowbreak}}\lccode`\~=`\-\lowercase{\def~{-\allowbreak}}\lccode`\~=`\@\lowercase{\def~{@\allowbreak}}\catcode`\_=\active\catcode`\/=\active\catcode`\-=\active\catcode`\@=\active\scantokens{#1\noexpand}\endgroup}}
