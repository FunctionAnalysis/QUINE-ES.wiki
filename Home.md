__Welcome to the quine wiki!

# Why call it ""QUINE?"
## The logician
Willard van Orman Quine was a mathematician and philosopher. He authored several works throughout his life, including an excellent book titled "Mathematical Logic."  Quine is quoted as saying > “it is within science itself, and not in some prior philosophy, that reality is to be identified and described” 

Quine is also known to have married logic and science, a marked difference from his colleagues in the field.

[SEP Site on Quine - Philosopher](http://plato.stanford.edu/entries/quine/)
## The use of logic

SWI-Prolog may be known as a theorem proof system to some, but also has strong applications to artificial intelligence.  Ivan Bratko has written a work on this relationship, and himself was head of an institute which studied and developed A.I.

[SWI-Prolog Manual](http://www.swi-prolog.org/pldoc/doc_for?object=manual)
[Official SWIPL Site](http://www.swi-prolog.org/)

## Traditional QUINE programs

A traditional program in computer science known as a "quine" program is an empty program which simply replicates its own source code.  This application is not that form of program.

# Overview of AI and Expert Systems
Artificial intelligence applied to cyber security should not be a concern, as long as proper care is placed in writing and executing such an application.  The same can be said of any autonomous tool or application.  The use of the "intelligence" aspect in the form of an expert system assumes learning along with continued monitoring and decision making conducted by humans.

## What an Expert System Does

An expert system (ES) relies on a knowledge based along with the ability to follow algorithms in "ïf-then" ruling structures to enable decision making at a level an expert in the field would decide upon.  This application maintains the rule structure and algorithms needed, but no knowledge base is provided, as the cyber security field is primarily seen as more of an "art" then science in that the context informs the decision made more than a set procedure to follow.


# The intelligence of this QUINE

This application, which shall now be referred to simply as QUINE, uses the ruling structure developed by Ivan Bratko for detecting broken fuses in a substation.  The adaptation of this rule set is directly applied to network monitoring and cyclic port forensics.

## The code that learns

Perhaps a predominant feature in any expert system is that it learns.  QUINE possess a feature to enable this in subsequent releases, and also create additions to the knowledge base deployed alongside the release.

## The code that teaches

Given the delicacy and potential for high-impact results in each decision made by practitioners of cyber security, it is strongly recommended not to let QUINE operate without a "hand at the helm" meaning a human should always be the final arbiter of an action proposed by QUINE.  

# Ok, so how does it work?
## This section discusses features of QUINE v1.0.1
By equating the variable of “Vuln” for “vulnerable” to the argument or “Args” of [_S1], a request from the user to identify if the port specified is in fact vulnerable is possible. With no human input, the next step in this process is to begin the best first search. 


The ability of the software to isolate useful forensic data along with data relevant to network defense is shown by output which comes from entering the request of “gather_args(X,Y).” in the prolog terminal. The option to trace calls of predicates and variables starts when the user enters “trace.” into the terminal. The following is the listed output from a trace that comes from the gather_args query:

`X = Y, Y = [] ;
   Redo: (7) gather_args(_G8151722, _G8151723) ? Listinggather_args([], []).
gather_args([+A|C], [B|D]) :- !,
        unknown(port(A, B)),
        gather_args(C, D).
gather_args([A|B], [A|C]) :-
        gather_args(B, C).
gather_args(port(A), port(B)) :-
        on_signal(A, B, _),
        port(A),
        port((B| A)).
gather_args(file(D, E), G) :-
        '$append'(A, [tuple('All files', *.*)], B),
        A=..[chain|B],
        current_prolog_flag(hwnd, F),
        working_directory(C, C),
        call(get(@display,
                 win_file_name(D,
                               A,
                               E,
                               directory:=C,
                               owner:=F),
                 G)).
win_menu:gather_args([], []).
win_menu:gather_args([+A|C], [B|D]) :- !,
        gather_arg(A, B),
        gather_args(C, D).
win_menu:gather_args([A|B], [A|C]) :-
        gather_args(B, C).
`
The binding of T0 to [] is a signifier of both the ability to again structure lists from the scan as well as the capability to further refine the use of the best first search by restructuring the software. If required, the ability to set T0 to X from the output listed by the gather_args query, in addition to the [_S1] argument as a binding to a port, the hypothesis of the list resulting is of forensic information associated with that port.
