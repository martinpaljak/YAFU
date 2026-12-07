# same as Github
export TZ := UTC
export LC_ALL := C.UTF-8

default: today
	./mvnw -T1C clean verify

today:
	# for a dirty tree, set the date to today
	test -z "$(shell git status --porcelain)" || ./mvnw versions:set -DnewVersion=$$(date +%y.%m.%d)-SNAPSHOT -DgenerateBackupPoms=false

fast:
	./mvnw -T1C install -Dmaven.test.skip=true -Dspotbugs.skip=true
	
fetch:
	./fetch.sh

# SSH signatures of an attached security key against ssh-keygen and yausa (touch needed)
parity:
	./parity.sh

reuse:
	reuse --no-multiprocessing lint
