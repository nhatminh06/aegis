use strict;
use warnings;
use IO::Socket::INET;
use IPC::Open2;
use Cwd qw(abs_path);

# An upload-pack-only HTTP endpoint for the disposable, read-only Git fixture.
my $server = IO::Socket::INET->new(LocalAddr=>'0.0.0.0', LocalPort=>8080,
                                  Listen=>8, ReuseAddr=>1) or die "listen: $!";
$SIG{ALRM} = sub { die "request deadline\n" };
while (my $client = $server->accept()) {
    eval {
        alarm 15;
        my $request = <$client> // die "request missing";
        my ($method, $path) = split / /, $request;
        my $length = 0;
        my $headers = 0;
        while (my $line = <$client>) {
            $headers += length $line;
            die "headers too large" if $headers > 8192;
            last if $line =~ /^\r?\n$/;
            $length = $1 if $line =~ /^Content-Length:\s*(\d+)\s*$/i;
            die "chunked requests unsupported" if $line =~ /^Transfer-Encoding:/i;
        }
        die "body too large" if $length > 8192;
        my @args;
        my $prefix = '';
        my $type;
        if ($method eq 'GET' && $path eq '/repo.git/info/refs?service=git-upload-pack') {
            @args = ('--stateless-rpc', '--advertise-refs');
            $prefix = "001e# service=git-upload-pack\n0000";
            $type = 'application/x-git-upload-pack-advertisement';
        } elsif ($method eq 'POST' && $path eq '/repo.git/git-upload-pack') {
            @args = ('--stateless-rpc');
            $type = 'application/x-git-upload-pack-result';
        } else {
            print $client "HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
            die "route rejected";
        }
        my $body = '';
        while (length($body) < $length) {
            my $n = read($client, my $part, $length-length($body));
            die "incomplete body" unless $n;
            $body .= $part;
        }
        # ConfigMap HEAD is a projection symlink; Git requires its real snapshot directory.
        my $repo = abs_path('/repos/repo.git/..data') // abs_path('/repos/repo.git');
        my $pid = open2(my $out, my $in, 'git', '-c', 'safe.directory='.$repo,
                        'upload-pack', @args, $repo);
        print $in $body;
        close $in;
        my $response = $prefix;
        while (read($out, my $part, 8192)) {
            $response .= $part;
            die "response too large" if length($response) > 131072;
        }
        close $out;
        waitpid($pid, 0);
        die "upload-pack failed" if $?;
        print $client "HTTP/1.0 200 OK\r\nContent-Type: $type\r\nContent-Length: ".length($response).
                      "\r\nConnection: close\r\n\r\n$response";
    };
    alarm 0;
    close $client;
}
