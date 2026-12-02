#!/system/bin/sh
# Root + module bisect in one shot:
#   hello0 = no init function   -> proves ELF/versons/struct path loads at all
#   hello1 = empty init, but its __this_module.init was shifted 0x150 -> 0x160
#            to match the vendor struct module (do_init_module reads [x19,#0x160])
NS=y7sf
D=/data/local/tmp
cd $D || exit 1
n=0
run() {
    n=$((n + 1))
    setprop debug.$NS.meta -
    setprop debug.$NS.cmd "$1 #$n"
    i=0
    while [ $i -lt 60 ]; do
        sleep 0.3
        [ "$(getprop debug.$NS.cmd)" = "-" ] && break
        i=$((i + 1))
    done
    echo "  [$1] -> $(getprop debug.$NS.meta)"
}

rm -f c4.log
setprop debug.$NS.cmd -
setprop debug.$NS.meta -
setprop debug.$NS.daemon -
nohup ./g4y7s_w32 --keeper --uid0 --ns $NS --act --fork-after 1200 \
      --wptr 0xffffff8009dfc250 0xffffff8009eaa630 --log $D/c4.log \
      >/dev/null 2>&1 &
sleep 40
node=$(grep -o 'node=0x[0-9a-f]*' c4.log | tail -1 | cut -d= -f2)
echo "node=$node"
[ -z "$node" ] && { echo "FAIL no-node"; exit 2; }
L=$(printf '0x%x' $((node - 0x508 + 0x640)))
echo "swap L=$L"
./g4y7s_w32 --wptr 0xffffff8009e0bfb8 "$L" --rawl 2>&1 | tail -3
sleep 4
echo "daemon=$(getprop debug.$NS.daemon)"
[ "$(getprop debug.$NS.daemon)" != "i7rootd" ] && { echo "FAIL no-daemon"; exit 3; }

run "loopmount /data/media/0/hello0.img /dev/p0 ext2"
run "insmod /dev/p0/hello0.ko"
run "loopmount /data/media/0/hello1s.img /dev/p1 ext2"
run "insmod /dev/p1/hello1.ko"
echo "modules: $(cat /proc/modules | grep -c hello)"
