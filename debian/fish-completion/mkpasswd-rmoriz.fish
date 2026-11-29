# SPDX-License-Identifier: GPL-2.0-or-later

complete -c mkpasswd-rmoriz -s m -l method -r -f \
	-a '(mkpasswd-rmoriz --method=help 2>/dev/null | string match -rv "^Available" | string replace -r "\s.*" "")' \
	-d 'Select method TYPE'
complete -c mkpasswd-rmoriz -s 5 -d 'Like --method=md5crypt'
complete -c mkpasswd-rmoriz -s S -l salt -r -f -d 'Use the specified SALT'
complete -c mkpasswd-rmoriz -s R -l rounds -r -f -d 'Use the specified NUMBER of rounds'
complete -c mkpasswd-rmoriz -s P -l password-fd -r -f -d 'Read the password from file descriptor NUM'
complete -c mkpasswd-rmoriz -s s -d 'Like --password-fd=0'
complete -c mkpasswd-rmoriz -s h -l help -d 'Display this help and exit'
complete -c mkpasswd-rmoriz -s V -l version -d 'Output version information and exit'

complete -c mkpasswd-rmoriz -f
