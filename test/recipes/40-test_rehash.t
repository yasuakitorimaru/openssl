#! /usr/bin/env perl
# Copyright 2015-2018 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use File::Spec::Functions;
use File::Copy;
use File::Basename;
use OpenSSL::Glob;
use OpenSSL::Test qw/:DEFAULT srctop_file/;

setup("test_rehash");

#If "openssl rehash -help" fails it's most likely because we're on a platform
#that doesn't support the rehash command (e.g. Windows)
plan skip_all => "test_rehash is not available on this platform"
    unless run(app(["openssl", "rehash", "-help"]));

plan tests => 6;

indir "rehash.$$" => sub {
    prepare();
    ok(run(app(["openssl", "rehash", curdir()])),
       'Testing normal rehash operations');
}, create => 1, cleanup => 1;

indir "rehash.$$" => sub {
    prepare(sub { chmod 400, $_ foreach (@_); });
    ok(run(app(["openssl", "rehash", curdir()])),
       'Testing rehash operations on readonly files');
}, create => 1, cleanup => 1;

indir "rehash.$$" => sub {
    ok(run(app(["openssl", "rehash", curdir()])),
       'Testing rehash operations on empty directory');
}, create => 1, cleanup => 1;

indir "rehash.$$" => sub {
    prepare();
    chmod 0500, curdir();
  SKIP: {
      if (open(FOO, ">unwritable.txt")) {
          close FOO;
          skip "It's pointless to run the next test as root", 1;
      }
      isnt(run(app(["openssl", "rehash", curdir()])), 1,
           'Testing rehash operations on readonly directory');
    }
    chmod 0700, curdir();       # make it writable again, so cleanup works
}, create => 1, cleanup => 1;

# Two certificates with the same subject name get the links <hash>.0 and
# <hash>.1.  When the file behind <hash>.0 goes away, the next rehash must
# remove that link instead of keeping it, and must not leave two links to
# the remaining file.
indir "rehash-links.$$" => sub {
  SKIP: {
      skip "symbolic links are not available on this platform", 1
          unless eval { symlink("", ""); 1 };

      copy(srctop_file("test", "certs", "badalt3-cert.pem"), "a.pem")
          or die "Can't copy: $!\n";
      copy(srctop_file("test", "certs", "badalt4-cert.pem"), "b.pem")
          or die "Can't copy: $!\n";
      run(app(["openssl", "rehash", curdir()]))
          or die "Can't rehash\n";
      move("a.pem", "b.pem") or die "Can't move: $!\n";
      my $ok = run(app(["openssl", "rehash", curdir()]));

      opendir(my $dh, curdir()) or die "Can't open directory: $!\n";
      my @links = sort grep { -l $_ } readdir($dh);
      closedir($dh);
      my @targets = map { readlink($_) } @links;
      ok($ok && scalar @links == 1 && $links[0] =~ /^[0-9a-f]{8}\.0$/
         && $targets[0] eq "b.pem",
         'Testing removal of links to files that no longer exist');
    }
}, create => 1, cleanup => 1;

# An old link spelled differently (here "<hash>.00") is read as the same id
# as the link "<hash>.0" that is kept as-is.  Removing the stale one must
# not remove the kept one.
indir "rehash-alias.$$" => sub {
  SKIP: {
      skip "symbolic links are not available on this platform", 1
          unless eval { symlink("", ""); 1 };

      copy(srctop_file("test", "certs", "badalt3-cert.pem"), "a.pem")
          or die "Can't copy: $!\n";
      run(app(["openssl", "rehash", curdir()]))
          or die "Can't rehash\n";
      opendir(my $dh, curdir()) or die "Can't open directory: $!\n";
      my ($link) = grep { -l $_ } readdir($dh);
      closedir($dh);
      die "No link created\n" unless defined $link;
      symlink("gone.pem", $link . "0") or die "Can't symlink: $!\n";
      my $ok = run(app(["openssl", "rehash", curdir()]));

      ok($ok && -l $link && readlink($link) eq "a.pem",
         'Testing that a kept link survives a stale link with the same id');
    }
}, create => 1, cleanup => 1;

sub prepare {
    my @pemsourcefiles = sort glob(srctop_file('test', "*.pem"));
    my @destfiles = ();

    die "There are no source files\n" if scalar @pemsourcefiles == 0;

    my $cnt = 0;
    foreach (@pemsourcefiles) {
        my $basename = basename($_, ".pem");
        my $writing = 0;

        open PEM, $_ or die "Can't read $_: $!\n";
        while (my $line = <PEM>) {
            if ($line =~ m{^-----BEGIN (?:CERTIFICATE|X509 CRL)-----}) {
                die "New start in a PEM blob?\n" if $writing;
                $cnt++;
                my $destfile =
                    catfile(curdir(),
                            $basename . sprintf("-%02d", $cnt) . ".pem");
                push @destfiles, $destfile;
                open OUT, '>', $destfile
                    or die "Can't write $destfile\n";
                $writing = 1;
            }
            print OUT $line if $writing;
            if ($line =~ m|^-----END |) {
                close OUT if $writing;
                $writing = 0;
            }
        }
        die "No end marker in $basename\n" if $writing;
    }
    die "No test PEM files produced\n" if $cnt == 0;

    foreach (@_) {
        die "Internal error, argument is not CODE"
            unless (ref($_) eq 'CODE');
        $_->(@destfiles);
    }
}
