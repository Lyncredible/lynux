# ~/.bashrc: run by interactive bash shells. Lynux image default.
case $- in
    *i*) ;;
    *) return ;;
esac
HISTCONTROL=ignoreboth
PS1='\u@\h:\w\$ '
