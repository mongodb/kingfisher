# Run through make_demos.sh, which builds the synthetic Git history.
Output scan.gif
Set Shell "bash"
Set Width 1240
Set Height 920
Set FontSize 23
Set FontFamily "Menlo"
Set LineHeight 1.18
Set Margin 36
Set MarginFill "#001e2b"
Set Padding 30
Set BorderRadius 16
Set Theme {"background":"#102733","foreground":"#e4f1f5","cursor":"#00ed64","brightGreen":"#00ed64","green":"#58ef9d","yellow":"#ffce70","cyan":"#77ddf1","brightCyan":"#73e5ff","brightBlue":"#a8c9ff"}
Set WindowBar Colorful
Set WindowBarSize 48
Set Framerate 15
Set TypingSpeed 40ms

Hide
Type@1ms "export PS1='\[\e[1;92m\]❯\[\e[0m\] ' GIT_PAGER=cat"
Enter
Type@1ms "demo_screen() { clear; printf '\033[1;92mDemo intentionally slowed down for readability\033[0m\n\n'; }"
Enter
Type@1ms "demo_screen"
Enter
Type@1ms "kingfisher --version"
Enter
Sleep 400ms
Type@1ms "git -C demo log --oneline"
Enter
Sleep 400ms
Type@1ms "# Synthetic credentials, local mock validation"
Enter
Show
Sleep 900ms
Type "kingfisher scan demo --view-report"
Sleep 900ms

# Pause between excerpts from the same scan, keeping both findings on screen.
# Playwright opens the matching JSON without launching the default browser.
Hide
Ctrl+U
Type@1ms "demo_screen; cat github.txt; read -s; cat gcp.txt; read -s; demo_screen; cat summary.txt"
Enter
Wait+Screen@8s /publish\.env/
Show
Sleep 1800ms
Enter
Wait+Screen@8s /Inactive Credential/
Sleep 3300ms
Hide
Enter
Wait+Screen@8s /Scan Summary/
Sleep 250ms
Show
Sleep 2800ms
