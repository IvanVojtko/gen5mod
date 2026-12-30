#!/system/bin/sh
# Run once per boot by the stock init service "flash_recovery".
# Starts SSH, then keeps network ADB up unless it was switched off in the engineering menu.
/system/bin/start sshd
while true; do
    if [ "$(/system/bin/getprop persist.service.adb.tcp.enable)" = "1" ] && [ "$(/system/bin/getprop init.svc.adbd)" != "running" ]; then
        /system/bin/start adbd
    fi
    /system/bin/sleep 30
done
