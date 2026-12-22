# Explore apctl with the demo site

In this tutorial we will build apctl from source and run it against a demo site: three
made-up APs and their clients, with a day of history. We will make an account, look at
the APs, clients and events apctl shows, and bring in the site's settings so the
editors open up.

You need no APs. The demo site exists only as a capture that apctl reads, and apctl
sends nothing anywhere, so nothing you do here can touch a real network.

> Before you start, make sure you have `git`, a Rust toolchain (`cargo`), and Docker or
> Podman. Everything else is built or pulled along the way.

## Step 1: Get the source

```sh
git clone https://github.com/trexx/rust-apctl
cd rust-apctl
```

Every command from here on runs in the `rust-apctl` folder.

## Step 2: Build apctl and informdump

First the web UI. apctl embeds it, so it has to exist before apctl is built. This runs
in a container, so it needs no Node.js on your machine:

```sh
scripts/check.sh --web
```

It ends without an error, and you have a new folder, `web/dist`.

Now apctl, and then `informdump`, the tool that plays the demo site. Build them one after
the other, not in one command:

```sh
cargo build --release
cargo build --release -p informdump
```

The first build takes several minutes. When both are done, check that they run:

```sh
target/release/apctl --version
```

```text
controller 0.29.1
```

(Your version may be newer.)

## Step 3: Make the demo site's settings

The demo site comes with the settings its made-up controller would have: the SSIDs,
the client names, and the keys the APs encrypt their traffic with. Write them to a file:

```sh
mkdir -p data
target/release/informdump demo-state > data/demo.json
```

`data` is ignored by git, so nothing here ends up in a commit.

## Step 4: Start apctl

```sh
target/release/apctl serve --data-dir data/demo --keys data/demo.json \
  --shadow-cmd "target/release/informdump demo --live"
```

apctl keeps running in this terminal and logs what it does. Among the first lines you
see these, each after a timestamp:

```text
INFO apctl: shadow mode: reading inform traffic from command `target/release/informdump demo --live`
WARN apctl: no account yet: open the web UI and make it with the setup code ABCD-EFGH-JKLM-NPQR
INFO apctl: web UI and API on http://127.0.0.1:8090
```

Your setup code is different. Leave apctl running.

Notice the words *shadow mode*: apctl is reading the demo's capture, as it would read a
capture of a real controller's traffic, and answers nothing. The
[shadow mode explanation](../explanation/shadow-mode.md) says more, for later.

## Step 5: Make your account

Open <http://127.0.0.1:8090> in a browser. apctl asks for a setup code, a username and
a password.

Copy the setup code from the terminal, choose a username and a password of 8 characters
or more, and choose **Create account**.

You are now on the **Overview**. At the top right you see **shadow mode** and your
username.

> If the page doesn't load, check the terminal: apctl may have stopped with an error.
> The most likely one is that port 8090 is taken by another program.

## Step 6: Look at the site

The Overview starts with a **Get started** panel, because apctl has no settings yet. We
will come back to it. Below it are the site's figures:

- **Access points: 3 / 3 online**
- **Clients**: about 16, split between 5 GHz and 2.4 GHz
- a red banner about a suspicious network nearby, a copy of the network "Homestead"

Then a card for each AP: **Living Room**, **Upstairs** and **Studio**, each a U6-Mesh,
with its clients, CPU, memory and channels.

Choose **Living Room**. Its page shows the AP in detail: its radios, its clients, and
charts of its history. The demo fills in a day of history at the start, and the newest
points arrive as the demo goes on, so the charts fill in further after a minute or two.

Now visit the pages along the top, in turn:

1. **Clients**: every client, with its AP, SSID, band and signal. Choose one, for example
   **MacBook-Air**, to see its own page.
2. **Events**: what happened on the site, newest first. You see clients connecting and
   warnings of poor experience for a client called **esp-greenhouse** on Studio.
3. **Logs**: the APs' own syslog. Type `hostapd` in the search box to see only the
   lines about clients joining.

## Step 7: Bring in the settings

Choose **Networks**. Under the SSID **Homestead** it says **Settings not imported**:
apctl sees the network on the air, but has no settings for it.

Go back to the **Overview**. In the **Get started** panel, choose **Choose backup or
snapshot…** and pick the file `data/demo.json` from Step 3.

The **Get started** panel goes away. Choose **Networks** again: there are now two SSIDs
under **Settings**, **Homestead** and **Homestead IoT**, each with **Edit** and
**Delete**. Notice the line above them: *shadow mode: you can try changes and see what
they would send*.

Choose **Edit** on **Homestead IoT**, look through the editor, and close it without
saving.

## Step 8: Stop and start again

In the terminal, press Ctrl-C. apctl logs that it is shutting down and ends.

Run the command from Step 4 again, and reload the page in the browser. This time apctl
prints no setup code, and you are still signed in: the account, the settings and the
history are kept in `data/demo`.

When you are done, press Ctrl-C again. To start the tutorial from the beginning, delete
`data/demo`.

## What you have done

You have built apctl and `informdump`, run apctl against a site played from a capture,
made its account, found your way around its pages, and imported a site's settings into
it.

Where to go next:

- To run apctl for a real site, start with
  [How to run apctl with Docker](../how-to/run-with-docker.md).
- To see how apctl takes the place of the official controller, read
  [About apctl and the APs](../explanation/apctl-and-the-aps.md).
