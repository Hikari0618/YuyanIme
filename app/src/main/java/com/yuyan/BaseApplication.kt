package com.yuyan

import android.app.Application
import androidx.work.Configuration
import com.yuyan.imemodule.application.Launcher
import com.yuyan.imemodule.utils.CrashHandler

/**
 * Applicaiton入口
 * @since 2019/6/18
 *
 * 实现 [Configuration.Provider]：WorkManager 的自动初始化已在 manifest 里移除，
 * 改为按需初始化（只有真的开了定时同步才会 getInstance），避免进程一起来就多 4 条线程。
 */
class BaseApplication : Application(), Configuration.Provider {

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder().build()

    override fun onCreate() {
        super.onCreate()
        CrashHandler.instance.init(this)
        Launcher.instance.initData(baseContext)
    }
}
